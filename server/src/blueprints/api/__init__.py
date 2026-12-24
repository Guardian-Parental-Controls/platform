from src.blueprints.api.devices import api_devices_bp
from src.blueprints.api.users import api_users_bp
from src.blueprints.api.schedule import api_schedule_bp
from src.blueprints.api.blocklists import api_blocklists_bp
from src.blueprints.api.time import api_time_bp
from src.blueprints.api.tasks import api_tasks_bp

from src.blueprints.api.alerts import api_alerts_bp
from src.blueprints.api.pairing import api_pairing_bp
from src.blueprints.api.dashboard import api_dashboard_bp
from src.blueprints.api.installed_apps import api_installed_apps_bp
from src.blueprints.api.approvals import api_approvals_bp
from src.blueprints.api.android_device_policy import api_android_device_policy_bp
from src.blueprints.api.linux_device_policy import api_linux_device_policy_bp
from src.blueprints.api.nintendo import api_nintendo_bp
from src.blueprints.api.xbox import api_xbox_bp
from src.blueprints.api.screenshots import api_screenshots_bp
from src.blueprints.api.files import api_files_bp
from src.blueprints.api.video import api_video_bp
from src.blueprints.api.youtube import api_youtube_bp
from src.blueprints.api.hardware_baseline import api_hardware_baseline_bp
from src.blueprints.api.windows_laps import api_windows_laps_bp
from src.blueprints.api.ai import api_ai_bp
from src.blueprints.api.sharing_api import sharing_api_bp
from src.blueprints.api.session import api_session_bp
from src.blueprints.api.workspaces import api_workspaces_bp
from src.blueprints.api.workspace_supervisor import api_workspace_supervisor_bp

__all__ = [
    'api_devices_bp',
    'api_users_bp',
    'api_schedule_bp',
    'api_blocklists_bp',
    'api_time_bp',
    'api_tasks_bp',
    'api_alerts_bp',
    'api_pairing_bp',
    'api_dashboard_bp',
    'api_installed_apps_bp',
    'api_approvals_bp',
    'api_android_device_policy_bp',
    'api_linux_device_policy_bp',
    'api_nintendo_bp',
    'api_xbox_bp',
    'api_screenshots_bp',
    'api_files_bp',
    'api_video_bp',
    'api_youtube_bp',
    'api_hardware_baseline_bp',
    'api_windows_laps_bp',
    'api_ai_bp',
    'sharing_api_bp',
    'api_session_bp',
    'api_workspaces_bp',
    'api_workspace_supervisor_bp',
]
