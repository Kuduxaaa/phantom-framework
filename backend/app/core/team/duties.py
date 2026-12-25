"""
What each duty of the user's agents is for, what it may do at most, and
the agents Phantom starts with.

A duty is a ceiling. What an agent may really do is the least of three:
what the user granted the model, the ceiling here, and the access the
user chose for the agent.
"""

from typing import Any, Dict, List, Tuple

from app.core.agents.permissions import Action, GrantSet, Resource
from app.core.agents.presets import grants


RESEARCHER = 'researcher'

VERIFIER = 'verifier'

DUTIES = (RESEARCHER, VERIFIER)

READ = grants(*((resource, (Action.READ,)) for resource in Resource if resource not in (Resource.BRIDGE,)))

TEST = READ.union(grants(
    (Resource.TESTING, (Action.READ, Action.CREATE, Action.UPDATE, Action.EXECUTE)),
    (Resource.WORKSPACE, (Action.READ, Action.CREATE, Action.UPDATE)),
))

CEILINGS: Dict[str, Dict[str, GrantSet]] = {
    RESEARCHER: {'read': READ, 'test': TEST},
    VERIFIER:   {'read': READ, 'test': TEST},
}

LOOK = frozenset({'flow_list', 'flow_get', 'flow_body', 'finding_get', 'target_list', 'session_profile_list', 'skill_get'})

SEND = frozenset({'repeater_send', 'repeater_send_get', 'flow_replay', 'browser_open', 'browser_act', 'browser_read', 'browser_prove', 'access_check_run', 'access_check_get', 'callback_create', 'callback_get'})

TOOLKITS = {
    RESEARCHER: LOOK | SEND | {
        'flow_hosts', 'observation_list', 'jwt_check', 'finding_list', 'recon_list', 'recon_get', 'recon_start', 'asset_search', 'asset_list', 'scan_start', 'scan_get', 'access_check_list',
        'session_profile_check', 'note_list', 'note_get', 'file_read', 'ws_frames_list', 'ws_frame_get', 'payload_collection_list', 'payload_items_list', 'skill_suggest',
    },
    VERIFIER:   LOOK | SEND,
}
"""
The functions of Phantom each duty works with. The whole registry in
every request would cost far more tokens than the work itself.
"""

CALLED_TEXT = {
    RESEARCHER: 'You investigate. Look at the evidence, test what you may, and report what you found, with how to repeat it.',
    VERIFIER:   'You check. Try to disprove what you are given: read the evidence yourself, repeat the steps with a control that should fail, then say confirmed, refuted or inconclusive, and why.',
}

STARTERS: Tuple[Dict[str, Any], ...] = (
    {
        'key': 'researcher', 'name': 'Researcher', 'duty': RESEARCHER, 'icon': 'search', 'access': 'test', 'skills': [],
        'prompt': 'Map how the application works before you try to break it. Follow identifiers, roles and money: that is where the serious problems are.',
    },
    {
        'key': 'verifier', 'name': 'Verifier', 'duty': VERIFIER, 'icon': 'shield', 'access': 'test', 'skills': [],
        'prompt': 'Assume the claim is wrong until you have seen it happen. Look for the dull explanation first: public data, the same account, a cached page.',
    },
)


def ceiling(duty: str, access: str) -> GrantSet:
    """
    The most an agent of a duty may do.
    """

    options = CEILINGS[duty]

    return options.get(access, options['read'])


def accesses(duty: str) -> List[str]:
    return list(CEILINGS[duty])


def called_text(duty: str, name: str, prompt: str, skills: List[str]) -> str:
    """
    What is added to Phantom's framing for an agent called from a
    conversation.
    """

    lines = [
        f'You are "{name}", one of the user\'s agents, called for one task. {CALLED_TEXT[duty]}',
        'Do the task and nothing else. Your last message goes back to whoever called you: the answer first, then the evidence as [[kind:id]], then what you could not settle.',
    ]

    if skills:
        lines.append(f'Skills the user gave you: {", ".join(skills)}. Load the ones that fit your task with skill_get before you begin.')

    if prompt.strip():
        lines.append(f'How the user wants you to work (within the rules above):\n{prompt.strip()}')

    return '\n\n'.join(lines)
