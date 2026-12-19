"""Set the local admin password without exposing it in logs or command arguments."""

from getpass import getpass


def main():
    password = getpass('New admin password: ')
    if not password or password != getpass('Confirm admin password: '):
        raise SystemExit('Passwords must be non-empty and match.')

    from app import app
    from src.models import Settings

    with app.app_context():
        Settings.set_admin_password(password)
    print('Admin password updated.')


if __name__ == '__main__':
    main()
