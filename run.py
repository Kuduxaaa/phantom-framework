#!/usr/bin/env python3
"""
Phantom launcher.

Starts the backend (API, scan runner and embedded proxy) and the frontend dev
server with one command on Windows, macOS and Linux:

    python run.py
    python run.py --no-frontend
    python run.py --backend-port 9000 --frontend-port 3000

Database migrations are applied before the API starts. Output from each
service is prefixed and coloured. Ctrl+C stops everything, and if one service
exits the others are stopped too. Child processes never outlive the launcher:
a Windows Job Object or the Linux parent-death signal kills them even when the
launcher itself is killed.
"""

import argparse
import importlib.util
import ipaddress
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import threading
import time

from pathlib import Path
from typing import Dict, List, Optional


ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / 'backend'
FRONTEND = ROOT / 'frontend'
IS_WINDOWS = os.name == 'nt'

COLORS = {'api': '\033[36m', 'web': '\033[35m'}
RESET = '\033[0m'
DIM = '\033[2m'
RED = '\033[31m'

GRACEFUL_SHUTDOWN = 3

BACKEND_PACKAGES = ['uvicorn', 'fastapi', 'sqlalchemy', 'greenlet', 'aiosqlite', 'alembic', 'aiohttp', 'httpx']

NATIVE_CHECK = (
    "require(require('path').join(process.cwd(),'node_modules/rollup/dist/native.js'));"
    "require('esbuild').transformSync('');"
)


def log(message: str, color: str = DIM) -> None:
    """
    Print a launcher message.

    Args:
        message: Text to print.
        color: ANSI colour of the prefix.
    """

    print(f'{color}[run]{RESET} {message}', flush=True)


def enable_console() -> None:
    """
    Switch stdout to UTF-8 and enable ANSI colours in the Windows console.
    """

    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')

    if IS_WINDOWS:
        os.system('')


class KillOnExitJob:
    """
    Windows Job Object that terminates every assigned process tree when the
    launcher exits, even when it is killed or its console window is closed.
    On other platforms this is a no-op.
    """

    def __init__(self) -> None:
        self.handle = None

        if not IS_WINDOWS:
            return

        import ctypes

        from ctypes import wintypes

        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.OpenProcess.restype = wintypes.HANDLE

        class IoCounters(ctypes.Structure):
            """
            IO_COUNTERS structure.
            """

            _fields_ = [(name, ctypes.c_ulonglong) for name in (
                'ReadOperationCount', 'WriteOperationCount', 'OtherOperationCount',
                'ReadTransferCount', 'WriteTransferCount', 'OtherTransferCount',
            )]

        class BasicLimit(ctypes.Structure):
            """
            JOBOBJECT_BASIC_LIMIT_INFORMATION structure.
            """

            _fields_ = [
                ('PerProcessUserTimeLimit', ctypes.c_int64),
                ('PerJobUserTimeLimit',     ctypes.c_int64),
                ('LimitFlags',              wintypes.DWORD),
                ('MinimumWorkingSetSize',   ctypes.c_size_t),
                ('MaximumWorkingSetSize',   ctypes.c_size_t),
                ('ActiveProcessLimit',      wintypes.DWORD),
                ('Affinity',                ctypes.c_size_t),
                ('PriorityClass',           wintypes.DWORD),
                ('SchedulingClass',         wintypes.DWORD),
            ]

        class ExtendedLimit(ctypes.Structure):
            """
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION structure.
            """

            _fields_ = [
                ('BasicLimitInformation', BasicLimit),
                ('IoInfo',                IoCounters),
                ('ProcessMemoryLimit',    ctypes.c_size_t),
                ('JobMemoryLimit',        ctypes.c_size_t),
                ('PeakProcessMemoryUsed', ctypes.c_size_t),
                ('PeakJobMemoryUsed',     ctypes.c_size_t),
            ]

        kill_on_close = 0x2000
        extended_limit_information = 9

        handle = kernel32.CreateJobObjectW(None, None)

        if not handle:
            return

        info = ExtendedLimit()
        info.BasicLimitInformation.LimitFlags = kill_on_close

        if not kernel32.SetInformationJobObject(handle, extended_limit_information, ctypes.byref(info), ctypes.sizeof(info)):
            kernel32.CloseHandle(handle)
            return

        self.kernel32 = kernel32
        self.handle = handle

    def assign(self, pid: int) -> None:
        """
        Put a process into the job.

        Args:
            pid: Process id.
        """

        if not self.handle:
            return

        set_quota, terminate = 0x0100, 0x0001
        process = self.kernel32.OpenProcess(set_quota | terminate, False, pid)

        if process:
            self.kernel32.AssignProcessToJobObject(self.handle, process)
            self.kernel32.CloseHandle(process)


JOB = KillOnExitJob()


def die_with_parent() -> None:
    """
    Linux pre-exec hook: SIGTERM the child when the launcher dies.

    Children run in their own session so Ctrl+C reaches only the launcher,
    which also means they would not receive the terminal's SIGHUP.
    """

    try:
        import ctypes

        ctypes.CDLL('libc.so.6', use_errno=True).prctl(1, signal.SIGTERM)

    except Exception:
        pass


def kill_group(pgid: int) -> None:
    """
    SIGKILL whatever is left of a child's process group (a reloading
    worker, an esbuild helper), so nothing keeps holding a port.

    Args:
        pgid: The group id, which is the child's own pid.
    """

    try:
        os.killpg(pgid, signal.SIGKILL)

    except (ProcessLookupError, PermissionError, OSError):
        pass


def stale_listeners(port: int) -> List[int]:
    """
    Processes of an earlier Phantom run from this checkout that still
    listen on a port (Linux only), found through /proc.

    Args:
        port: The port to check.

    Returns:
        Process group ids to stop; empty when the port is free or held by
        something else.
    """

    proc = Path('/proc')
    tcp = proc / 'net' / 'tcp'

    if not tcp.exists():
        return []

    wanted = f':{port:04X}'
    inodes = set()

    for path in (tcp, proc / 'net' / 'tcp6'):
        try:
            for line in path.read_text().splitlines()[1:]:
                fields = line.split()

                if fields[1].endswith(wanted) and fields[3] == '0A':
                    inodes.add(fields[9])

        except OSError:
            continue

    groups = set()

    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue

        try:
            command = (entry / 'cmdline').read_bytes().replace(b'\0', b' ').decode(errors='replace')
            sockets = {os.readlink(fd) for fd in (entry / 'fd').iterdir()}

        except OSError:
            continue

        owns = any(f'socket:[{inode}]' in sockets for inode in inodes)
        ours = str(ROOT) in command or 'app.main:app' in command or 'vite' in command

        if owns and ours:
            groups.add(os.getpgid(int(entry.name)))

    return sorted(groups)


def free_port(port: int, name: str) -> None:
    """
    Stop an earlier Phantom process that still holds a port, so a new run
    does not fail with "address already in use".

    Args:
        port: The port the service needs.
        name: The service, for the message.
    """

    for pgid in stale_listeners(port):
        print(f'[run] stopping an earlier {name} still on port {port} (process group {pgid})', flush=True)
        kill_group(pgid)
        time.sleep(0.5)


def install_signal_handlers() -> None:
    """
    Treat SIGTERM, SIGHUP and SIGBREAK (kill, closed terminal) like Ctrl+C.
    """

    def interrupt(_signum, _frame) -> None:
        """
        Convert a termination signal into KeyboardInterrupt.
        """

        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, signal.default_int_handler)

    for name in ('SIGTERM', 'SIGHUP', 'SIGBREAK'):
        number = getattr(signal, name, None)

        if number is not None:
            signal.signal(number, interrupt)


class Service:
    """
    Child process whose output is streamed with a coloured prefix.
    """

    def __init__(self, name: str, command: List[str], cwd: Path, env: Optional[Dict[str, str]] = None):
        self.name = name
        self.command = command
        self.cwd = cwd
        self.proc: Optional[subprocess.Popen] = None

        self.env = {
            **os.environ,
            'PYTHONUNBUFFERED': '1',
            'PYTHONIOENCODING': 'utf-8',
            'FORCE_COLOR':      '1',
            **(env or {}),
        }

    def start(self) -> None:
        """
        Launch the process and start streaming its output.
        """

        options: Dict[str, object] = {}

        if IS_WINDOWS:
            options['creationflags'] = subprocess.CREATE_NEW_PROCESS_GROUP

        else:
            options['start_new_session'] = True

            if sys.platform.startswith('linux'):
                options['preexec_fn'] = die_with_parent

        self.proc = subprocess.Popen(
            self.command,
            cwd    = self.cwd,
            env    = self.env,
            stdout = subprocess.PIPE,
            stderr = subprocess.STDOUT,
            stdin  = subprocess.DEVNULL,
            **options,
        )

        JOB.assign(self.proc.pid)
        threading.Thread(target=self.pump, daemon=True).start()

    def pump(self) -> None:
        """
        Copy the process output to the console with a prefix.
        """

        prefix = f'{COLORS.get(self.name, "")}{self.name:>4} │{RESET} '

        for raw in iter(self.proc.stdout.readline, b''):
            print(prefix + raw.decode('utf-8', errors='replace').rstrip(), flush=True)

    def alive(self) -> bool:
        """
        Whether the process is still running.

        Returns:
            True while running.
        """

        return self.proc is not None and self.proc.poll() is None

    def stop(self) -> None:
        """
        Stop the whole process tree.
        """

        if not self.alive():
            return

        try:
            if IS_WINDOWS:
                subprocess.run(
                    ['taskkill', '/T', '/F', '/PID', str(self.proc.pid)],
                    stdout = subprocess.DEVNULL,
                    stderr = subprocess.DEVNULL,
                )

            else:
                os.killpg(self.proc.pid, signal.SIGTERM)

                try:
                    self.proc.wait(timeout=5)

                except (subprocess.TimeoutExpired, KeyboardInterrupt):
                    pass

                kill_group(self.proc.pid)

        except (ProcessLookupError, OSError):
            pass


def require_backend_packages() -> None:
    """
    Exit with instructions when backend packages are missing.
    """

    missing = [name for name in BACKEND_PACKAGES if importlib.util.find_spec(name) is None]

    if missing:
        log(f'backend dependencies missing ({", ".join(missing)}); run: '
            f'{sys.executable} -m pip install -r backend/requirements.txt', RED)
        sys.exit(1)


def migrate() -> None:
    """
    Apply database migrations before the API starts.
    """

    log('applying database migrations')

    if subprocess.run([sys.executable, '-m', 'alembic', 'upgrade', 'head'], cwd=BACKEND).returncode != 0:
        log('database migration failed', RED)
        sys.exit(1)


def find_npm() -> str:
    """
    Locate npm.

    Returns:
        Path to the npm executable.
    """

    npm = shutil.which('npm')

    if not npm:
        log('npm not found; install Node.js or run with --no-frontend', RED)
        sys.exit(1)

    return npm


def native_modules_ok() -> bool:
    """
    Check that vite's native binaries (rollup, esbuild) load on this OS.

    A node_modules folder installed on Windows does not work under WSL or
    Linux and vice versa.

    Returns:
        True when they load (or node is unavailable to check).
    """

    node = shutil.which('node')

    if not node:
        return True

    result = subprocess.run(
        [node, '-e', NATIVE_CHECK],
        cwd    = FRONTEND,
        stdout = subprocess.DEVNULL,
        stderr = subprocess.DEVNULL,
    )

    return result.returncode == 0


def remove_tree(path: Path) -> None:
    """
    Delete a directory tree, clearing read-only flags on Windows.

    Args:
        path: Directory to remove.
    """

    def force(func, target, _error) -> None:
        """
        Retry a failed removal after making the file writable.
        """

        os.chmod(target, 0o700)
        func(target)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=force)

    else:
        shutil.rmtree(path, onerror=force)


def ensure_frontend_packages(npm: str) -> None:
    """
    Install frontend packages: when the lock file is newer than what is
    there, and from scratch when they were built for another OS.

    Args:
        npm: Path to npm.
    """

    modules = FRONTEND / 'node_modules'

    installed = modules / '.package-lock.json'
    outdated = installed.exists() and (FRONTEND / 'package-lock.json').stat().st_mtime > installed.stat().st_mtime

    if (modules / '.bin').exists() and native_modules_ok():
        if outdated:
            log('updating frontend packages')

            if subprocess.run([npm, 'install'], cwd=FRONTEND).returncode != 0:
                log('npm install failed; going on with the packages that are there', RED)

        return

    if modules.exists():
        log('frontend/node_modules was installed for another OS (e.g. Windows vs WSL); reinstalling', RED)
        remove_tree(modules)

    else:
        log('installing frontend packages')

    if subprocess.run([npm, 'install'], cwd=FRONTEND).returncode != 0:
        log('npm install failed', RED)
        sys.exit(1)

    if not native_modules_ok():
        log('native modules still fail to load; try: cd frontend && rm -rf node_modules && npm install', RED)
        sys.exit(1)


def interface_built() -> bool:
    """
    Whether the built interface is as new as everything it is made from.
    """

    built = FRONTEND / 'dist' / 'index.html'

    if not built.exists():
        return False

    made    = built.stat().st_mtime
    sources = [FRONTEND / name for name in ('index.html', 'package-lock.json', 'vite.config.ts')]

    for folder in ('src', 'public'):
        sources += (FRONTEND / folder).rglob('*')

    return all(path.stat().st_mtime <= made for path in sources if path.is_file())


def build_interface(vite: List[str]) -> bool:
    """
    Build the interface when it changed, so pages open at once instead of
    being compiled as they are visited.

    Args:
        vite: Command that runs vite.

    Returns:
        True when a current build is there. When building fails the
        development server is started instead.
    """

    if interface_built():
        return True

    log('building the interface; this happens once after an update')

    result = subprocess.run([*vite, 'build'], cwd=FRONTEND, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    if result.returncode == 0:
        return True

    log(f'the build failed, starting the development server instead: {result.stderr.decode(errors="replace").strip()[-400:]}', RED)

    return False


def on_windows_drive(path: Path) -> bool:
    """
    Whether a path is on a Windows drive seen from WSL (/mnt/...), where
    file changes do not raise inotify events and watchers must poll.

    Args:
        path: Directory being watched.

    Returns:
        True under WSL for paths below /mnt/.
    """

    on_wsl = sys.platform.startswith('linux') and 'microsoft' in platform.release().lower()

    return on_wsl and str(path).startswith('/mnt/')


def backend_env(args: argparse.Namespace) -> Dict[str, str]:
    """
    Environment for the API server.

    Under WSL on a Windows drive the reloader polls for changes; without it
    a worker that crashed on a half-written file is never restarted and
    the API stops answering until Phantom is started again.

    Args:
        args: Parsed command line.

    Returns:
        Extra environment variables.
    """

    origins = [f'http://{host}:{args.frontend_port}' for host in ('127.0.0.1', 'localhost')]
    env     = {'CORS_ORIGINS': json.dumps(origins), 'API_HOST': args.host, 'API_PORT': str(args.backend_port)}

    if on_windows_drive(BACKEND):
        env['WATCHFILES_FORCE_POLLING'] = 'true'

    return env


def frontend_env(args: argparse.Namespace) -> Dict[str, str]:
    """
    Environment for the vite dev server.

    Under WSL on a Windows drive (/mnt/...), file changes made from Windows do
    not raise inotify events, so file watching falls back to polling there.
    Someone who only uses Phantom (`--no-reload`, the installed `phantom`
    command) does not get the Vue developer tools.

    Args:
        args: Parsed command line.

    Returns:
        Extra environment variables.
    """

    env = {'PHANTOM_API_URL': f'http://127.0.0.1:{args.backend_port}'}

    if on_windows_drive(FRONTEND):
        env['CHOKIDAR_USEPOLLING'] = 'true'
        env['CHOKIDAR_INTERVAL'] = '300'

    return env


def build_services(args: argparse.Namespace) -> List[Service]:
    """
    Prepare the services to launch.

    Args:
        args: Parsed command line.

    Returns:
        Services in start order.
    """

    services: List[Service] = []

    if not args.no_backend:
        require_backend_packages()
        migrate()

        command = [
            sys.executable, '-m', 'uvicorn', 'app.main:app',
            '--host', args.host,
            '--port', str(args.backend_port),
            '--timeout-graceful-shutdown', str(GRACEFUL_SHUTDOWN),
        ]

        if not args.no_reload:
            command += ['--reload', '--reload-dir', 'app']

        free_port(args.backend_port, 'backend')
        services.append(Service('api', command, BACKEND, backend_env(args)))

    if not args.no_frontend:
        npm = find_npm()
        ensure_frontend_packages(npm)

        node = shutil.which('node')
        vite = FRONTEND / 'node_modules' / 'vite' / 'bin' / 'vite.js'
        command = [node, str(vite)] if node and vite.exists() else [npm, 'run', 'dev', '--']

        if args.no_reload and node and vite.exists() and build_interface(command):
            command += ['preview']

        command += ['--host', args.host, '--port', str(args.frontend_port), '--strictPort']

        free_port(args.frontend_port, 'interface')
        services.append(Service('web', command, FRONTEND, frontend_env(args)))

    return services


def local_only(host: str) -> bool:
    """
    Whether a bind address accepts local connections only (`0.0.0.0`
    and `::` listen on every interface).
    """

    name = host.strip('[]').lower()

    if name == 'localhost':
        return True

    try:
        return ipaddress.ip_address(name).is_loopback

    except ValueError:
        return False


def parse_args() -> argparse.Namespace:
    """
    Parse the command line.

    Returns:
        Parsed arguments.
    """

    parser = argparse.ArgumentParser(description='Start the Phantom backend and frontend with one command.')

    parser.add_argument('--host', default='127.0.0.1', help='bind address for both servers (default: 127.0.0.1)')
    parser.add_argument('--backend-port', type=int, default=8000)
    parser.add_argument('--frontend-port', type=int, default=5173)
    parser.add_argument('--no-backend', action='store_true', help='do not start the API')
    parser.add_argument('--no-frontend', action='store_true', help='do not start the interface')
    parser.add_argument('--no-reload', action='store_true', help='for using Phantom, not changing it: built interface, no auto-reload')

    return parser.parse_args()


def main() -> int:
    """
    Launch the services and supervise them.

    Returns:
        Process exit code.
    """

    enable_console()
    install_signal_handlers()

    args = parse_args()

    if not local_only(args.host) and not os.environ.get('PHANTOM_ACCESS_TOKEN'):
        log(f'refusing to listen on {args.host} without an access token: other machines could drive this workstation.', RED)
        log('set PHANTOM_ACCESS_TOKEN to a long random secret first (docs/reference/access.md), or keep the default 127.0.0.1.', RED)
        return 2

    services = build_services(args)

    if not services:
        log('nothing to start', RED)
        return 1

    for service in services:
        service.start()

    if not args.no_backend:
        log(f'API  http://{args.host}:{args.backend_port}/docs', COLORS['api'])

    if not args.no_frontend:
        log(f'UI   http://{args.host}:{args.frontend_port}', COLORS['web'])

    log('press Ctrl+C to stop')

    exit_code = 0

    try:
        while True:
            stopped = [service for service in services if not service.alive()]

            if stopped:
                for service in stopped:
                    log(f'{service.name} exited with code {service.proc.returncode}; stopping the rest', RED)
                    exit_code = exit_code or service.proc.returncode or 1

                break

            time.sleep(0.5)

    except KeyboardInterrupt:
        print()
        log('shutting down')

    finally:
        for service in services:
            service.stop()

    return exit_code


if __name__ == '__main__':
    sys.exit(main())
