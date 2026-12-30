"""
What the user creates at Slack and Linear, from the same constants the
listeners use.
"""

import json

from app.core.integrations.slack import COMMAND, MENTION_EVENT


SLACK_CREATE_URL = 'https://api.slack.com/apps?new_app=1'

LINEAR_CREATE_URL = 'https://linear.app/settings/account/security'

BOT_SCOPES = ('app_mentions:read', 'channels:read', 'chat:write', 'commands', 'groups:read')

APP_TOKEN_SCOPE = 'connections:write'

LINEAR_SCOPES = ('read', 'issues:create', 'comments:create')


def slack_manifest() -> str:
    """
    The app manifest to paste when creating the Slack app.
    """

    return json.dumps({
        'display_information': {'name': 'Phantom'},
        'features': {
            'bot_user':       {'display_name': 'Phantom'},
            'slash_commands': [{'command': COMMAND, 'description': 'Ask Phantom privately', 'usage_hint': 'ask <question>'}],
        },
        'oauth_config': {'scopes': {'bot': list(BOT_SCOPES)}},
        'settings': {
            'event_subscriptions': {'bot_events': [MENTION_EVENT]},
            'socket_mode_enabled': True,
        },
    }, indent=2)
