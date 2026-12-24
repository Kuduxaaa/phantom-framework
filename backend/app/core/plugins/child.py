"""
The process a plugin runs in (started by `app.core.plugins.host`).

It is started as a plain file with `python -I`, so it imports nothing of
Phantom: a plugin sees only the request it is given, never the database,
settings or keys. It reads one JSON request from stdin,
imports the plugin's entry module, calls the named handler with the
request's input, and writes one JSON reply to stdout. Anything the
plugin prints goes to stderr, so it cannot forge the reply.

Usage: python -I child.py <plugin folder> <sdk folder>
"""

import importlib.util
import json
import os
import sys
import traceback


def reply(stream, payload) -> None:
    """
    Write the one reply and stop.
    """

    stream.write(json.dumps(payload))
    stream.flush()


def main() -> int:
    """
    Run one handler call.
    """

    plugin_dir, sdk_dir = sys.argv[1], sys.argv[2]
    out = sys.stdout
    sys.stdout = sys.stderr

    try:
        request = json.loads(sys.stdin.read())
        sys.path[:0] = [sdk_dir, plugin_dir]
        sys.dont_write_bytecode = True

        spec = importlib.util.spec_from_file_location('phantom_plugin_entry', os.path.join(plugin_dir, request['entry']))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        handler = getattr(module, request['handler'], None)

        if not callable(handler):
            reply(out, {'ok': False, 'error': f'the entry module has no function {request["handler"]}'})

            return 0

        reply(out, {'ok': True, 'result': handler(request['input'])})

    except Exception as error:
        frames = traceback.extract_tb(error.__traceback__)
        where = next((f'{os.path.basename(frame.filename)}:{frame.lineno}' for frame in reversed(frames) if frame.filename.startswith(plugin_dir)), '')
        reply(out, {'ok': False, 'error': f'{type(error).__name__}: {error}'[:500] + (f' ({where})' if where else '')})

    return 0


if __name__ == '__main__':
    sys.exit(main())
