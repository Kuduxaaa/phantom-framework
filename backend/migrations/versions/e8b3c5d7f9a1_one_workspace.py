"""one workspace

Revision ID: e8b3c5d7f9a1
Revises: d2b6f8a4c7e1
Create Date: 2026-12-25 01:00:00

Vaults are gone: everything belongs to the installation, and one row in
`workspace` holds its name, scope and engagement rules. The records of the
one vault stay. With more than one vault the upgrade stops before it
changes anything, because their records would be mixed.

What an agent could reach never grows here: a token that was limited to
vaults and reached none loses its access, and grants on the global payload
library are dropped (`payloads` covers the one library).

Audit seals are cleared. They were computed over the vault of each row, so
the rows are sealed again without it from the first one.
"""

import json

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'e8b3c5d7f9a1'
down_revision: Union[str, None] = 'd2b6f8a4c7e1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


OWNED: Dict[str, Tuple[List[str], Dict[str, List[str]]]] = {
    'access_checks':            (['ix_access_check_vault'], {}),
    'agent_approvals':          (['ix_agent_approvals_vault'], {}),
    'agent_audit':              (['ix_agent_audit_vault'], {}),
    'agent_conversations':      (['ix_agent_conversations_vault', 'ix_agent_conversations_agent'], {'ix_agent_conversations_recent': ['archived_at', 'last_message_at'], 'ix_agent_conversations_agent': ['agent_id']}),
    'agent_events':             ([], {}),
    'agent_messages':           ([], {}),
    'agent_tasks':              (['ix_agent_tasks_vault'], {}),
    'ai_usage':                 ([], {}),
    'annotations':              (['ix_annotation_vault_kind', 'ix_annotations_vault_id'], {}),
    'asset_events':             ([], {}),
    'asset_observations':       (['ix_asset_observation_vault'], {'ix_asset_observation_origin': ['source_kind', 'source_id']}),
    'asset_relations':          (['ix_asset_relation_peer'], {'ix_asset_relation_peer': ['peer_kind', 'peer_id']}),
    'asset_sync_states':        ([], {}),
    'attacks':                  (['ix_attack_vault_id_desc'], {}),
    'authorization_decisions':  (['ix_authorization_decisions_vault'], {}),
    'browser_steps':            (['ix_browser_step_vault'], {}),
    'comparisons':              (['ix_comparison_vault'], {'ix_comparison_order': ['saved', 'pinned', 'updated_at']}),
    'file_attachments':         (['ix_file_attachment_object'], {'ix_file_attachment_object': ['object_kind', 'object_id']}),
    'file_revisions':           (['ix_file_revision_ref'], {'ix_file_revision_ref': ['storage_ref']}),
    'note_folders':             (['ix_note_folder_vault'], {'ix_note_folder_parent': ['parent_id']}),
    'notes':                    ([], {}),
    'note_links':               (['ix_note_link_object'], {'ix_note_link_object': ['kind', 'object_id']}),
    'notifications':            ([], {}),
    'payload_collections':      (['ix_payload_collection_vault_name', 'ix_payload_collections_vault_id'], {'ix_payload_collection_name': ['name']}),
    'proxy_flows':              (['ix_flow_vault_created', 'ix_flow_vault_id_desc', 'ix_flow_vault_label', 'ix_proxy_flows_vault_id'], {'ix_flow_created': ['created_at'], 'ix_flow_label': ['session_label']}),
    'recon_runs':               (['ix_recon_run_vault'], {}),
    'repeater_tabs':            (['ix_repeater_tab_order'], {'ix_repeater_tab_order': ['closed_at', 'position']}),
    'report_drafts':            (['ix_report_drafts_vault_id'], {}),
    'reports':                  (['ix_report_vault'], {'ix_report_order': ['updated_at', 'id']}),
    'request_collection_items': ([], {}),
    'request_collections':      (['ix_request_collections_vault'], {}),
    'research_files':           (['ix_vault_file_folder', 'ix_vault_file_order', 'ix_vault_files_id'], {'ix_research_file_folder': ['folder_id', 'name_key'], 'ix_research_file_order': ['updated_at', 'id'], 'ix_research_files_id': ['id']}),
    'research_notes':           (['ix_research_note_order'], {'ix_research_note_order': ['updated_at', 'id']}),
    'research_workflows':       (['ix_research_workflow_vault'], {}),
    'saved_views':              (['ix_saved_view_vault_module', 'ix_saved_views_vault_id'], {'ix_saved_view_module': ['module']}),
    'scan_schedules':           ([], {}),
    'scope_entries':            (['ix_scope_entries_vault'], {'ix_scope_entries_effect': ['effect']}),
    'skill_usage':              ([], {}),
    'tags':                     (['ix_tag_vault_name', 'ix_tags_vault_id'], {'ix_tag_name': ['name']}),
    'targets':                  (['ix_targets_vault_id'], {}),
    'team_runs':                (['ix_team_run_vault'], {}),
    'testing_approvals':        (['ix_testing_approval_match'], {'ix_testing_approval_match': ['operation', 'host', 'status']}),
    'webhook_deliveries':       ([], {}),
    'workflow_runs':            ([], {}),
    'workflows':                ([], {}),
    'workspace_contexts':       ([], {}),
}
"""
Tables that only lose their `vault_id`: the indexes that go, and the ones
that take their place.
"""

UNIQUE: Dict[str, Tuple[List[str], str, str, List[str], Dict[str, List[str]]]] = {
    'access_expectations': ([], 'uq_access_expectation', 'uq_access_expectation', ['method', 'host', 'pattern'], {}),
    'asset_graph_views':   (['ix_asset_graph_views_vault_id'], 'uq_asset_graph_view_name', 'uq_asset_graph_view_name', ['name'], {}),
    'engagement_usage':    ([], 'uq_engagement_usage_vault_day', 'uq_engagement_usage_day', ['day'], {}),
    'research_assets':     (
        ['ix_research_asset_host', 'ix_research_asset_review', 'ix_research_asset_seen'], 'uq_research_asset_key', 'uq_research_asset_key', ['asset_type', 'key'],
        {'ix_research_asset_host': ['host'], 'ix_research_asset_review': ['review', 'asset_type'], 'ix_research_asset_seen': ['last_seen_at', 'id']},
    ),
    'session_profiles':    (['ix_session_profiles_vault_id'], 'uq_session_profiles_vault_name', 'uq_session_profiles_name', ['name'], {}),
}
"""
Tables whose unique key began with `vault_id`: the indexes that go, the old
and the new constraint, its columns, and the new indexes.
"""


def rows(statement: str, **values: Any) -> List[Any]:
    """
    The rows of a query.
    """

    return list(op.get_bind().execute(sa.text(statement), values))


def run(statement: str, **values: Any) -> None:
    """
    One data change.
    """

    op.get_bind().execute(sa.text(statement), values)


def loaded(value: Any) -> Any:
    """
    A JSON column as data, whatever the driver returned.
    """

    return json.loads(value) if isinstance(value, str) else value


def one_vault() -> Optional[int]:
    """
    The only vault's id, or None when there is none.

    Raises:
        RuntimeError: There are several.
    """

    found = rows('SELECT id, name FROM vaults ORDER BY id')

    if len(found) > 1:
        names = ', '.join(str(row[1]) for row in found)

        raise RuntimeError(f'This database has {len(found)} vaults ({names}). Phantom now keeps one workspace: open the previous version, delete the vaults you do not need, then upgrade again. Nothing was changed.')

    return found[0][0] if found else None


def renamed_grant(key: str) -> Optional[str]:
    """
    A `resource.action` grant under its new name; None when it is gone.
    """

    resource, _, action = key.partition('.')

    if resource == 'payloads_global':
        return None

    return f'engagement.{action}' if resource == 'vault_meta' else key


def convert_tokens(vault: Optional[int]) -> None:
    """
    Rename the grants, and end the access of tokens that reached no vault.
    """

    now = datetime.now(timezone.utc)

    for token, purpose, everywhere, grants, automatic, revoked in rows('SELECT id, purpose, all_vaults, grants, auto_approve, revoked_at FROM agent_tokens'):
        kept = {('engagement' if name == 'vault_meta' else name): actions for name, actions in (loaded(grants) or {}).items() if name != 'payloads_global'}
        approved = [key for key in map(renamed_grant, loaded(automatic) or []) if key is not None]
        reached = bool(everywhere) or bool(rows('SELECT 1 FROM agent_token_vaults WHERE token_id = :token AND vault_id = :vault', token=token, vault=vault or 0))

        if not reached:
            kept, approved = {}, []

            if purpose == 'pat' and revoked is None:
                run("UPDATE agent_tokens SET revoked_at = :now, revoked_reason = 'workspace' WHERE id = :token", now=now, token=token)

        run('UPDATE agent_tokens SET grants = :grants, auto_approve = :approved WHERE id = :token', grants=json.dumps(kept), approved=json.dumps(approved), token=token)


def convert_limits(vault: Optional[int]) -> None:
    """
    Turn off webhooks and environments that were limited to vaults that
    are not there: nothing starts to flow to them.
    """

    for table in ('webhooks', 'execution_environments'):
        for row, vaults in rows(f'SELECT id, vault_ids FROM {table}'):
            chosen = loaded(vaults)

            if (chosen is None and table == 'webhooks') or (vault is not None and vault in (chosen or [])):
                continue

            run(f'UPDATE {table} SET enabled = :off WHERE id = :row', off=False, row=row)


def convert_skills() -> None:
    """
    The vault's own skills become the user's, under a free id, and the
    vault's switches become the skills'.
    """

    for skill, enabled in rows('SELECT skill_id, enabled FROM skill_vault_settings'):
        run('UPDATE skills SET enabled = :enabled WHERE id = :skill', enabled=enabled, skill=skill)

    taken = {row[0] for row in rows("SELECT slug FROM skills WHERE scope = 'global'")}

    for skill, slug in rows("SELECT id, slug FROM skills WHERE scope = 'vault' ORDER BY id"):
        free, number = slug, 2

        while free in taken:
            free, number = f'{slug[:58]}-{number}', number + 1

        taken.add(free)
        run("UPDATE skills SET scope = 'global', slug = :slug WHERE id = :skill", slug=free, skill=skill)

    for version, grants in rows('SELECT id, requires_grants FROM skill_versions'):
        named = loaded(grants) or []
        renamed = list(dict.fromkeys(key for key in map(renamed_grant, named) if key is not None))

        if renamed != named:
            run('UPDATE skill_versions SET requires_grants = :grants WHERE id = :version', grants=json.dumps(renamed), version=version)


def convert_values(vault: Optional[int]) -> None:
    """
    Stored values that name the vault: file references, links and setting
    keys. The contents themselves are moved when Phantom starts. An
    installation with a vault was set up, so it is not asked again.
    """

    run("UPDATE file_revisions SET storage_ref = 'local:' || sha256 WHERE storage_ref LIKE 'local:v%'")
    run("UPDATE vault_files SET storage_ref = 'local:' || sha256 WHERE storage_ref LIKE 'local:v%'")
    run('DELETE FROM workspace_contexts')
    run('DELETE FROM audit_seals')

    if vault is None:
        return

    if not rows("SELECT 1 FROM app_settings WHERE key = 'setup.completed'"):
        run("INSERT INTO app_settings (key, value) VALUES ('setup.completed', 'true')")

    run("UPDATE notifications SET link = SUBSTR(link, :start) WHERE link LIKE :prefix", start=len(f'/vaults/{vault}') + 1, prefix=f'/vaults/{vault}/%')
    run("UPDATE app_settings SET key = 'assets.recheck' WHERE key = :key", key=f'assets.recheck.{vault}')


NEVER_REUSED = ('agent_events', 'findings', 'proxy_flows', 'research_notes')
"""
Tables whose ids are never given out twice.
"""


def _kwargs(table: str) -> Dict[str, Any]:
    """
    Table options a rebuild must repeat, since reflection drops them.
    """

    return {'sqlite_autoincrement': True} if table in NEVER_REUSED else {}


def _source(table: str) -> Optional[sa.Table]:
    """
    The table a rebuild copies, when reflection alone would lose something:
    SQLite reports no delete rule for `agent_conversations.parent_id`.
    """

    bind = op.get_bind()

    if table != 'agent_conversations' or bind.dialect.name != 'sqlite':
        return None

    found = sa.Table(table, sa.MetaData(), autoload_with=bind, resolve_fks=False)

    for constraint in found.foreign_key_constraints:
        if constraint.column_keys == ['parent_id']:
            constraint.ondelete = 'CASCADE'

    return found


def _counters() -> Dict[str, int]:
    """
    The highest id each of those tables ever gave out (SQLite only).
    """

    bind = op.get_bind()

    if bind.dialect.name != 'sqlite':
        return {}

    rows = bind.execute(sa.text('SELECT name, seq FROM sqlite_sequence')).all()

    return {name: seq for name, seq in rows if name in NEVER_REUSED}


def _restore(counters: Dict[str, int]) -> None:
    """
    Put the counters back after the tables were rebuilt.
    """

    bind = op.get_bind()

    for name, seq in counters.items():
        bind.execute(sa.text('DELETE FROM sqlite_sequence WHERE name = :name'), {'name': name})
        bind.execute(sa.text('INSERT INTO sqlite_sequence (name, seq) VALUES (:name, :seq)'), {'name': name, 'seq': seq})


def upgrade() -> None:
    vault = one_vault()

    convert_tokens(vault)
    convert_limits(vault)
    convert_skills()
    convert_values(vault)

    op.drop_table('agent_token_vaults')
    op.drop_table('skill_vault_settings')
    op.drop_table('vault_avatars')
    op.rename_table('vault_files', 'research_files')

    counters = _counters()

    for table, (gone, made) in OWNED.items():
        with op.batch_alter_table(table, copy_from=_source(table), table_kwargs=_kwargs(table)) as batch:
            for name in gone:
                batch.drop_index(name)

            batch.drop_column('vault_id')

        for name, columns in made.items():
            op.create_index(name, table, columns)

    for table, (gone, old, new, key, made) in UNIQUE.items():
        with op.batch_alter_table(table, table_kwargs=_kwargs(table)) as batch:
            for name in gone:
                batch.drop_index(name)

            batch.drop_constraint(old, type_='unique')
            batch.drop_column('vault_id')
            batch.create_unique_constraint(new, key)

        for name, columns in made.items():
            op.create_index(name, table, columns)

    with op.batch_alter_table('skills') as batch:
        batch.drop_index('ix_skill_vault')
        batch.drop_constraint('uq_skill_scope_slug', type_='unique')
        batch.drop_column('vault_id')
        batch.drop_column('scope_key')
        batch.create_unique_constraint('uq_skill_scope_slug', ['scope', 'slug'])

    with op.batch_alter_table('bounty_programs') as batch:
        batch.add_column(sa.Column('in_use', sa.Boolean(), nullable=False, server_default=sa.false()))

    run('UPDATE bounty_programs SET in_use = :yes WHERE vault_id IS NOT NULL', yes=True)

    with op.batch_alter_table('bounty_programs') as batch:
        batch.drop_index('ix_bounty_program_vault')
        batch.drop_column('vault_id')

    for table, column in (('agent_tokens', 'all_vaults'), ('webhooks', 'vault_ids'), ('execution_environments', 'vault_ids'), ('payload_items', 'source_vault_id')):
        with op.batch_alter_table(table) as batch:
            batch.drop_column(column)

    _restore(counters)

    with op.batch_alter_table('vaults') as batch:
        batch.drop_index('ix_vaults_id')
        batch.drop_index('ix_vaults_name')
        batch.drop_column('avatar_color')
        batch.drop_column('avatar_version')

    op.rename_table('vaults', 'workspace')
    op.create_index('ix_workspace_id', 'workspace', ['id'])
    op.create_index('ix_workspace_name', 'workspace', ['name'])

    if vault is not None:
        run('UPDATE workspace SET id = 1')


def downgrade() -> None:
    raise NotImplementedError('This step cannot be undone; restore the backup made before the upgrade')
