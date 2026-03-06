import os
import secrets
from datetime import datetime
from flask import Flask, render_template, redirect, url_for, request, flash, send_from_directory, jsonify
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from models import db, User, TeamsGroup, SharedLink, user_teams, SystemSetting, AuditLog
from functools import wraps

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'default-secret-key')
app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024  # Default 500MB limit
app.config['UPLOAD_FOLDER'] = os.getenv('FTP_ROOT', 'FTPFolder')

# --- Helper Functions ---
def log_action(user_id, action, details=None):
    try:
        log = AuditLog(
            user_id=user_id,
            action=action,
            details=details,
            ip_address=request.remote_addr
        )
        db.session.add(log)
        db.session.commit()
    except Exception as e:
        print(f"Failed to log action: {e}")
        db.session.rollback()

# --- Database Configuration ---
# Using SQLite exclusively as requested
app.config['SQLALCHEMY_DATABASE_URI'] = "sqlite:///axolotl_webftp.db"
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)

def load_system_settings():
    with app.app_context():
        try:
            # Ensure tables exist
            db.create_all()
            
            # Load max file size
            size_setting = SystemSetting.query.filter_by(key='max_file_size').first()
            if size_setting:
                app.config['MAX_CONTENT_LENGTH'] = int(size_setting.value) * 1024 * 1024
            
            # Load allowed file types
            type_setting = SystemSetting.query.filter_by(key='allowed_types').first()
            if type_setting:
                app.config['ALLOWED_EXTENSIONS'] = set(type_setting.value.split(','))
            else:
                app.config['ALLOWED_EXTENSIONS'] = None # All allowed by default
        except Exception:
            pass # Silent fail if DB not ready

load_system_settings()

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

@app.context_processor
def inject_settings():
    return dict(using_sqlite=True)

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'Admin':
            flash('Admin access required.')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# --- Initialization Logic ---
def check_initial_setup():
    with app.app_context():
        db.create_all()
        admin = User.query.filter_by(username='Admin').first()
        if not admin:
            # Create a placeholder Admin if not exists (will need password setup)
            return True
        return False

# --- Routes ---

@app.before_request
def before_request():
    # If Admin hasn't set password, redirect to setup (except for setup routes)
    if request.endpoint not in ['setup_admin', 'static']:
        admin = User.query.filter_by(username='Admin').first()
        if not admin or not admin.password_hash:
            return redirect(url_for('setup_admin'))

@app.route('/setup-admin', methods=['GET', 'POST'])
def setup_admin():
    admin = User.query.filter_by(username='Admin').first()
    if admin and admin.password_hash:
        return redirect(url_for('login'))

    if request.method == 'POST':
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        if password != confirm_password:
            flash('Passwords do not match!')
            return render_template('setup_admin.html')
        
        hashed_pw = generate_password_hash(password)
        if not admin:
            admin = User(username='Admin', password_hash=hashed_pw, role='Admin')
            db.session.add(admin)
        else:
            admin.password_hash = hashed_pw
        
        db.session.commit()
        
        # Ensure FTPFolder structure
        os.makedirs(os.path.join(app.config['UPLOAD_FOLDER'], 'Home'), exist_ok=True)
        os.makedirs(os.path.join(app.config['UPLOAD_FOLDER'], 'TeamsFolder'), exist_ok=True)
        
        flash('Admin setup complete. Please login.')
        return redirect(url_for('login'))
        
    return render_template('setup_admin.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()
        
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            log_action(user.id, "login", f"Successful login from {request.remote_addr}")
            # Create home folder if it doesn't exist
            if user.role != 'Admin':
                user_home = os.path.join(app.config['UPLOAD_FOLDER'], 'Home', user.username)
                os.makedirs(user_home, exist_ok=True)
                if not user.home_folder:
                    user.home_folder = user_home
                    db.session.commit()
                    
            return redirect(url_for('dashboard'))
        flash('Invalid username or password.')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/')
@app.route('/dashboard')
@login_required
def dashboard():
    view = request.args.get('view', 'home')
    path = request.args.get('path', '')
    team_name = request.args.get('team', '')
    
    base_dir = app.config['UPLOAD_FOLDER']
    
    if view == 'team' and team_name:
        # Verify team membership
        team = TeamsGroup.query.filter_by(name=team_name).first()
        if not team or (current_user.role != 'Admin' and team not in current_user.teams):
            flash("Access denied to team folder.")
            return redirect(url_for('dashboard'))
        
        root_path = os.path.join(base_dir, 'TeamsFolder', team_name)
    else:
        # Default to Home
        view = 'home'
        root_path = os.path.join(base_dir, 'Home', current_user.username)
        if current_user.role == 'Admin' and not os.path.exists(root_path):
            # Admin might not have a home folder yet, use root FTPFolder if viewing 'all'?
            # User request: "FTPUsers will be able to upload/download files... Admins will have additional section"
            # Let's keep Admin in Home for consistency or root if they choose.
            # Actually, per requirements: "Admins... will allow admin to manage users"
            # Let's assume Admin also has a home.
            os.makedirs(root_path, exist_ok=True)

    current_root = os.path.abspath(os.path.join(root_path, path))
    if not current_root.startswith(os.path.abspath(root_path)):
        current_root = root_path
        path = ''

    # Get directory contents
    try:
        items = []
        if os.path.exists(current_root):
            for entry in os.scandir(current_root):
                items.append({
                    'name': entry.name,
                    'is_dir': entry.is_dir(),
                    'size': entry.stat().st_size if entry.is_file() else 0,
                    'mtime': datetime.fromtimestamp(entry.stat().st_mtime).strftime('%Y-%m-%d %H:%M')
                })
        items.sort(key=lambda x: (not x['is_dir'], x['name'].lower()))
    except Exception as e:
        flash(f"Error accessing directory: {str(e)}")
        items = []

    # Calculate stats
    total_files = 0
    total_size = 0
    
    if current_user.role == 'Admin':
        # System-wide stats for Admins
        if os.path.exists(base_dir):
            for r, d, files in os.walk(base_dir):
                for f in files:
                    total_files += 1
                    total_size += os.path.getsize(os.path.join(r, f))
    else:
        # Personal stats for Users
        if os.path.exists(root_path):
            for r, d, files in os.walk(root_path):
                for f in files:
                    total_files += 1
                    total_size += os.path.getsize(os.path.join(r, f))

    # Teams for sidebar/switcher
    teams = []
    if current_user.role == 'Admin':
        teams = TeamsGroup.query.all()
    else:
        teams = current_user.teams

    return render_template('dashboard.html', 
                           user=current_user, 
                           items=items, 
                           current_path=path,
                           view=view,
                           team_name=team_name,
                           total_files=total_files,
                           total_size=format_size(total_size),
                           teams=teams)

def format_size(size):
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"

@app.route('/create-folder', methods=['POST'])
@login_required
def create_folder():
    view = request.form.get('view', 'home')
    path = request.form.get('path', '')
    team_name = request.form.get('team', '')
    folder_name = request.form.get('folder_name')
    
    if not folder_name:
        flash("Folder name is required.")
        return redirect(url_for('dashboard', view=view, path=path, team=team_name))
    
    base_dir = app.config['UPLOAD_FOLDER']
    if view == 'team' and team_name:
        team = TeamsGroup.query.filter_by(name=team_name).first()
        if not team or (current_user.role != 'Admin' and team not in current_user.teams):
            flash("Permission denied.")
            return redirect(url_for('dashboard'))
        root_path = os.path.join(base_dir, 'TeamsFolder', team_name)
    else:
        root_path = os.path.join(base_dir, 'Home', current_user.username)

    target_dir = os.path.abspath(os.path.join(root_path, path, folder_name))
    if target_dir.startswith(os.path.abspath(root_path)):
        os.makedirs(target_dir, exist_ok=True)
        log_action(current_user.id, "create_folder", f"Folder: {folder_name} at {path or '/'}")
        flash(f"Folder '{folder_name}' created.")
    else:
        flash("Unauthorized path.")
        
    return redirect(url_for('dashboard', view=view, path=path, team=team_name))

@app.route('/upload', methods=['POST'])
@login_required
def upload_file():
    view = request.form.get('view', 'home')
    path = request.form.get('path', '')
    team_name = request.form.get('team', '')
    
    if 'file' not in request.files:
        flash('No file part')
        return redirect(url_for('dashboard', view=view, path=path, team=team_name))
    
    file = request.files['file']
    if file.filename == '':
        flash('No selected file')
        return redirect(url_for('dashboard', view=view, path=path, team=team_name))
    
    # Check allowed extensions if configured
    if app.config.get('ALLOWED_EXTENSIONS'):
        ext = file.filename.rsplit('.', 1)[-1].lower() if '.' in file.filename else ''
        if ext not in app.config['ALLOWED_EXTENSIONS']:
            flash(f"File type not allowed. Allowed: {', '.join(app.config['ALLOWED_EXTENSIONS'])}")
            return redirect(url_for('dashboard', view=view, path=path, team=team_name))

    base_dir = app.config['UPLOAD_FOLDER']
    if view == 'team' and team_name:
        team = TeamsGroup.query.filter_by(name=team_name).first()
        if not team or (current_user.role != 'Admin' and team not in current_user.teams):
            flash("Permission denied.")
            return redirect(url_for('dashboard'))
        root_path = os.path.join(base_dir, 'TeamsFolder', team_name)
    else:
        root_path = os.path.join(base_dir, 'Home', current_user.username)

    target_dir = os.path.abspath(os.path.join(root_path, path))
    if target_dir.startswith(os.path.abspath(root_path)):
        file.save(os.path.join(target_dir, file.filename))
        log_action(current_user.id, "upload", f"File: {file.filename}")
        flash(f"File '{file.filename}' uploaded successfully.")
    else:
        flash("Unauthorized path.")
        
    return redirect(url_for('dashboard', view=view, path=path, team=team_name))

@app.route('/download/<path:filename>')
@login_required
def download_file(filename):
    user_home = os.path.join(app.config['UPLOAD_FOLDER'], 'Home', current_user.username)
    file_path = os.path.join(user_home, filename)
    if os.path.exists(file_path) and file_path.startswith(user_home):
        return send_from_directory(os.path.dirname(file_path), os.path.basename(file_path), as_attachment=True)
    flash("File not found.")
    return redirect(url_for('dashboard'))

@app.route('/share', methods=['POST'])
@login_required
def share_file():
    view = request.form.get('view', 'home')
    path = request.form.get('path', '')
    team_name = request.form.get('team', '')
    filename = request.form.get('filename')
    
    base_dir = app.config['UPLOAD_FOLDER']
    if view == 'team' and team_name:
        team = TeamsGroup.query.filter_by(name=team_name).first()
        if not team or (current_user.role != 'Admin' and team not in current_user.teams):
            return jsonify({'status': 'error', 'message': 'Permission denied'})
        root_path = os.path.join(base_dir, 'TeamsFolder', team_name)
    else:
        root_path = os.path.join(base_dir, 'Home', current_user.username)

    full_path = os.path.abspath(os.path.join(root_path, path, filename))
    if not full_path.startswith(os.path.abspath(root_path)):
         return jsonify({'status': 'error', 'message': 'Invalid path'})
    
    if os.path.exists(full_path):
        is_folder = os.path.isdir(full_path)
        token = secrets.token_urlsafe(16)
        new_link = SharedLink(token=token, file_path=full_path, is_folder=is_folder, user_id=current_user.id)
        db.session.add(new_link)
        db.session.commit()
        log_action(current_user.id, "share_create", f"{'Folder' if is_folder else 'File'}: {filename}")
        return jsonify({'status': 'success', 'link': url_for('shared_file', token=token, _external=True)})
    
    return jsonify({'status': 'error', 'message': 'Item not found'})

@app.route('/delete-share/<int:share_id>', methods=['POST'])
@login_required
def delete_share(share_id):
    share = db.session.get(SharedLink, share_id)
    if not share:
        flash("Share not found.")
        return redirect(url_for('shared_by_me'))
    
    # Only owner or Admin can delete
    if current_user.role != 'Admin' and share.user_id != current_user.id:
        flash("Permission denied.")
        return redirect(url_for('shared_by_me'))
        
    filename = share.file_path.split('/')[-1]
    db.session.delete(share)
    db.session.commit()
    log_action(current_user.id, "share_delete", f"Deleted share for: {filename}")
    flash(f"Share for '{filename}' deleted.")
    return redirect(url_for('shared_by_me'))

@app.route('/s/<token>')
def shared_file(token):
    link = SharedLink.query.filter_by(token=token).first_or_404()
    subpath = request.args.get('path', '')
    
    full_path = os.path.abspath(os.path.join(link.file_path, subpath))
    if not full_path.startswith(os.path.abspath(link.file_path)):
        return "Invalid path", 403

    if not os.path.exists(full_path):
        flash("Linked item no longer exists.")
        return redirect(url_for('login'))

    if os.path.isdir(full_path):
        # Folder view for shared link
        items = []
        for entry in os.scandir(full_path):
            items.append({
                'name': entry.name,
                'is_dir': entry.is_dir(),
                'size': entry.stat().st_size if entry.is_file() else 0,
                'mtime': datetime.fromtimestamp(entry.stat().st_mtime).strftime('%Y-%m-%d %H:%M'),
                'path': os.path.join(subpath, entry.name)
            })
        items.sort(key=lambda x: (not x['is_dir'], x['name'].lower()))
        return render_template('shared_folder.html', items=items, token=token, current_path=subpath, folder_name=os.path.basename(link.file_path))
    else:
        return send_from_directory(os.path.dirname(full_path), os.path.basename(full_path), as_attachment=True)

@app.route('/save-settings', methods=['POST'])
@admin_required
def save_settings():
    max_size = request.form.get('max_file_size')
    allowed_types = request.form.get('allowed_types')
    
    # Save or update settings
    for key, value in {'max_file_size': max_size, 'allowed_types': allowed_types}.items():
        setting = SystemSetting.query.filter_by(key=key).first()
        if setting:
            setting.value = value
        else:
            setting = SystemSetting(key=key, value=value)
            db.session.add(setting)
    
    db.session.commit()
    load_system_settings() # Reload into app.config
    flash("System settings updated.")
    return redirect(url_for('manage_users'))

@app.route('/shared-by-me')
@login_required
def shared_by_me():
    # Only show links created by the current user
    links = SharedLink.query.filter_by(user_id=current_user.id).order_by(SharedLink.created_at.desc()).all()
    return render_template('shared.html', links=links)

# --- Admin Routes ---
@app.route('/manage-users')
@admin_required
def manage_users():
    active_tab = request.args.get('tab', 'manage')
    users = User.query.all()
    teams = TeamsGroup.query.all()
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(200).all()
    
    settings = {s.key: s.value for s in SystemSetting.query.all()}
    if 'max_file_size' not in settings: settings['max_file_size'] = '500'
    if 'allowed_types' not in settings: settings['allowed_types'] = ''
    
    return render_template('manage.html', users=users, teams=teams, settings=settings, logs=logs, active_tab=active_tab)

@app.route('/create-user', methods=['POST'])
@admin_required
def create_user():
    username = request.form.get('username')
    password = request.form.get('password')
    role = request.form.get('role', 'FTPUser')
    
    if User.query.filter_by(username=username).first():
        flash("Username already exists.")
    else:
        hashed_pw = generate_password_hash(password)
        new_user = User(username=username, password_hash=hashed_pw, role=role)
        db.session.add(new_user)
        db.session.commit()
        
        # Pre-create home folder
        if role != 'Admin':
            user_home = os.path.join(app.config['UPLOAD_FOLDER'], 'Home', username)
            os.makedirs(user_home, exist_ok=True)
            new_user.home_folder = user_home
            db.session.commit()
            
        flash(f"User '{username}' created.")
    return redirect(url_for('manage_users'))

@app.route('/delete-user/<int:user_id>', methods=['POST'])
@admin_required
def delete_user(user_id):
    user = User.query.get_or_404(user_id)
    if user.username == 'Admin':
        flash("Cannot delete primary Admin.")
    else:
        db.session.delete(user)
        db.session.commit()
        flash(f"User '{user.username}' deleted.")
    return redirect(url_for('manage_users'))

@app.route('/create-team', methods=['POST'])
@admin_required
def create_team():
    name = request.form.get('name')
    if TeamsGroup.query.filter_by(name=name).first():
        flash("Team already exists.")
    else:
        folder_path = os.path.join(app.config['UPLOAD_FOLDER'], 'TeamsFolder', name)
        os.makedirs(folder_path, exist_ok=True)
        new_team = TeamsGroup(name=name, folder_path=folder_path)
        db.session.add(new_team)
        db.session.commit()
        flash(f"Team '{name}' created.")
    return redirect(url_for('manage_users'))

@app.route('/add-to-team', methods=['POST'])
@admin_required
def add_to_team():
    user_id = request.form.get('user_id')
    team_id = request.form.get('team_id')
    user = User.query.get(user_id)
    team = TeamsGroup.query.get(team_id)
    
    if user and team:
        if team not in user.teams:
            user.teams.append(team)
            db.session.commit()
            flash(f"Added '{user.username}' to team '{team.name}'.")
        else:
            flash("User already in team.")
    return redirect(url_for('manage_users'))

@app.route('/remove-from-team', methods=['POST'])
@admin_required
def remove_from_team():
    user_id = request.form.get('user_id')
    team_id = request.form.get('team_id')
    user = db.session.get(User, user_id)
    team = db.session.get(TeamsGroup, team_id)
    
    if user and team:
        if team in user.teams:
            user.teams.remove(team)
            db.session.commit()
            log_action(current_user.id, "team_removal", f"Removed {user.username} from {team.name}")
            flash(f"Removed '{user.username}' from team '{team.name}'.")
    return redirect(url_for('manage_users'))

@app.route('/reset-password/<int:user_id>', methods=['POST'])
@admin_required
def reset_password(user_id):
    user = User.query.get_or_404(user_id)
    new_password = request.form.get('new_password')
    if new_password:
        user.password_hash = generate_password_hash(new_password)
        db.session.commit()
        log_action(current_user.id, "password_reset", f"Reset password for {user.username}")
        flash(f"Password for user '{user.username}' has been reset.")
    return redirect(url_for('manage_users'))

@app.route('/update-team/<int:team_id>', methods=['POST'])
@admin_required
def update_team(team_id):
    team = TeamsGroup.query.get_or_404(team_id)
    new_name = request.form.get('name')
    if new_name and new_name != team.name:
        if TeamsGroup.query.filter_by(name=new_name).first():
            flash("Team name already exists.")
        else:
            old_path = team.folder_path
            new_path = os.path.join(app.config['UPLOAD_FOLDER'], 'TeamsFolder', new_name)
            try:
                if os.path.exists(old_path):
                    os.rename(old_path, new_path)
                else:
                    os.makedirs(new_path, exist_ok=True)
                team.name = new_name
                team.folder_path = new_path
                db.session.commit()
                flash(f"Team updated to '{new_name}'.")
            except Exception as e:
                flash(f"Error updating team folder: {str(e)}")
    return redirect(url_for('manage_users'))
# --- Main Run ---
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True, port=5000)
