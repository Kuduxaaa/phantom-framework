"""
The rules no grant can override (`docs/agents/permissions.md`).

Everything else an agent does is decided by its grants, including
changing a workspace's scope, creating and deleting workspace, deleting or
pruning captured history and finalising, reopening or exporting a
report (the `full_access` preset grants all of it). What stays refused
is whatever would let an agent widen its own access or reach outside
the workstation; the services enforce it through `in_agent_call`,
whatever the token's grants, and this list is what the interface shows
next to the grant matrix.
"""

HARD_RULES = (
    'Create, change, rotate or revoke tokens and their grants, its own or any other',
    'Add, change or remove model providers, their keys, grants or "allowed without asking"',
    'Rename, disconnect or remove connected agents',
    'Turn the MCP server on or off',
    'Change the privacy policies: what agents and exports receive of secrets, the Intruder agent policy and the history retention policy',
    'Submit anything to an external program or platform',
    'Create, change, enable, disable, import or delete skills (agents only read them)',
)
