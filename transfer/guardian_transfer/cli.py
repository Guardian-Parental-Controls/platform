"""Command line for the Guardian transfer mediary."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path

from .errors import TransferError
from .gate import SupervisorReviewGate
from .service import TransferConfig, TransferService


def _load_token(path):
    token_path = Path(path)
    try:
        info = token_path.lstat()
    except OSError as exc:
        raise TransferError('Cannot read supervisor token file.', code='invalid_token_file') from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
        raise TransferError('Supervisor token file must be a regular mode-600 file.', code='invalid_token_file')
    token = token_path.read_text(encoding='utf-8').strip()
    if not token.startswith('gws_sup_'):
        raise TransferError('Supervisor token file does not contain a workspace token.', code='invalid_token_file')
    return token


def build_parser():
    parser = argparse.ArgumentParser(prog='guardian-transfer', description='Safe Guardian Workspace project import/export mediary.')
    parser.add_argument('--project-root', required=True)
    parser.add_argument('--import-root', required=True)
    parser.add_argument('--export-root', required=True)
    parser.add_argument('--state-dir', required=True)
    subparsers = parser.add_subparsers(dest='command', required=True)

    import_parser = subparsers.add_parser('import', help='Copy selected files from the designated inbox into the project')
    import_parser.add_argument('paths', nargs='+')

    export_parser = subparsers.add_parser('export', help='Submit an export review and copy files only if allowed')
    export_parser.add_argument('paths', nargs='+')
    export_parser.add_argument('--supervisor-url', required=True)
    export_parser.add_argument('--workspace', required=True)
    export_parser.add_argument('--token-file', required=True)
    export_parser.add_argument('--request-id')
    export_parser.add_argument('--project-name', default='project')
    export_parser.add_argument('--target', default='export')
    export_parser.add_argument('--description', default='')

    events_parser = subparsers.add_parser('events', help='Show local transfer audit events')
    events_parser.add_argument('--limit', type=int, default=50)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    service = None
    try:
        config = TransferConfig.from_paths(
            project_root=args.project_root,
            import_root=args.import_root,
            export_root=args.export_root,
            state_dir=args.state_dir,
        )
        gate = None
        if args.command == 'export':
            gate = SupervisorReviewGate(
                args.supervisor_url,
                args.workspace,
                _load_token(args.token_file),
            )
        service = TransferService(config, gate=gate)
        if args.command == 'import':
            result = service.import_files(args.paths)
        elif args.command == 'export':
            result = service.export_files(
                args.paths,
                request_id=args.request_id,
                project_name=args.project_name,
                target=args.target,
                description=args.description,
            )
        else:
            result = {'success': True, 'events': service.list_events(args.limit)}
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result.get('success') else 1
    except TransferError as exc:
        print(json.dumps(exc.as_dict(), sort_keys=True))
        return 2
    finally:
        if service is not None:
            service.close()


if __name__ == '__main__':
    raise SystemExit(main())
