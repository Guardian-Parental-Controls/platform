"""Full-page SPA routes for Guardian Workspaces."""

from flask import Blueprint

from src.blueprints.ui.spa import render_spa_shell

ui_workspaces_bp = Blueprint('ui_workspaces', __name__)


@ui_workspaces_bp.route('/workspaces')
def workspaces():
    return render_spa_shell('workspaces')


@ui_workspaces_bp.route('/workspaces/<workspace_ref>')
def workspace_detail(workspace_ref):
    return render_spa_shell(f'workspaces/{workspace_ref}')
