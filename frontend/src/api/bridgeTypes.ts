/**
 * Agent Bridge API types (`backend/app/schemas/bridge/`, routes in
 * `docs/agents/bridge-routes.md`): conversations, messages, tasks,
 * approvals, the events the interface receives on its WebSocket, and the
 * workspace context it publishes.
 */

export type ParticipantKind = 'user' | 'agent' | 'provider' | 'system'

export interface Participant {
  kind:     ParticipantKind
  agent_id: string | null
}

export type BridgeRefKind =
  | 'vault' | 'target' | 'scan' | 'flow' | 'ws_session' | 'ws_frame' | 'repeater_send' | 'note' | 'note_folder'
  | 'file' | 'finding' | 'report' | 'report_section' | 'payload_collection' | 'asset' | 'comparison' | 'repeater'
  | 'repeater_tab' | 'tag' | 'view' | 'attack' | 'conversation' | 'message' | 'task' | 'skill'

export interface BridgeRef {
  kind:         BridgeRefKind
  id:           number | string
  revision_id?: number
}

export interface Conversation {
  id:                    number
  vault_id:              number
  title:                 string
  agent_id:              string | null
  provider_id:           string | null
  pinned:                boolean
  archived_at:           string | null
  share_context:         boolean
  model?:                string | null
  sharing_confirmed_at?: string | null
  allowed_tools?:        string[] | null
  team_run_id?:         number | null
  bypass_approvals?:     boolean
  created_by:            Participant
  created_at:            string | null
  updated_at:            string | null
  last_seq:              number
  last_event_id:         number | null
  last_message_at:       string | null
}

export interface ConversationPage {
  items:       Conversation[]
  next_offset: number | null
}

export interface ConversationQuery {
  vault_id:  number
  search?:   string
  pinned?:   boolean
  archived?: boolean
  offset?:   number
  limit?:    number
}

export interface ConversationCreate {
  vault_id:          number
  title?:            string
  agent_id?:         string | null
  share_context?:    boolean
  model?:            string | null
  confirm_sharing?:  boolean
  bypass_approvals?: boolean
}

export interface ConversationUpdate {
  title?:            string
  pinned?:           boolean
  archived?:         boolean
  share_context?:    boolean
  model?:            string | null
  confirm_sharing?:  boolean
  allowed_tools?:    string[] | null
  bypass_approvals?: boolean
}

export type Delivery = 'queued' | 'delivered' | 'failed'

export type PlanState = 'pending' | 'running' | 'done' | 'skipped' | 'failed'

export interface PlanStep {
  title: string
  state: PlanState
}

export type MessageType = 'text' | 'attachment' | 'tool_call' | 'tool_result' | 'progress' | 'error' | 'approval_request' | 'approval_response' | 'reasoning'

export interface Message {
  id:               number
  conversation_id:  number
  vault_id:         number
  seq:              number
  sender:           Participant
  type:             MessageType
  content:          string
  refs:             BridgeRef[]
  task_id:          number | null
  delivery:         Delivery
  failed_reason:    string | null
  streaming:        boolean
  share_sensitive?: boolean
  attempts:         number
  created_at:       string | null
  delivered_at:     string | null
  failed_at:        string | null
  completed_at:     string | null
}

export interface MessagePage {
  items:          Message[]
  next_after_seq: number
}

export interface MessageCreate {
  type?:            'text' | 'attachment'
  content:          string
  refs?:            BridgeRef[]
  task_id?:         number | null
  share_sensitive?: boolean
}

export type TaskState = 'queued' | 'delivered' | 'running' | 'awaiting_approval' | 'paused' | 'completed' | 'failed' | 'cancelled' | 'expired'

export interface Task {
  id:                  number
  vault_id:            number
  conversation_id:     number | null
  requested_by:        Participant
  assigned_agent_id:   string | null
  action:              string
  instructions:        string
  context_refs:        BridgeRef[]
  state:               TaskState
  state_reason:        string | null
  progress:            { percent?: number | null; text?: string | null; plan?: PlanStep[] | null } | null
  result_text:         string | null
  result_refs:         BridgeRef[]
  error:               { code: string; message?: string | null } | null
  attempts:            number
  max_attempts:        number
  lease_expires_at:    string | null
  deadline_at:         string | null
  sensitive:           boolean
  created_at:          string | null
  updated_at:          string | null
  started_at:          string | null
  completed_at:        string | null
  cancel_requested_at: string | null
}

export type ApprovalState = 'pending' | 'approved' | 'denied' | 'expired'

export interface Approval {
  id:              number
  vault_id:        number
  conversation_id: number | null
  task_id:         number | null
  message_id:      number | null
  requested_by:    Participant
  operation:       string
  resources:       BridgeRef[]
  grant:           string | null
  reason:          string | null
  state:           ApprovalState
  expires_at:      string | null
  decided_at:      string | null
  decided_by:      string | null
  note:            string | null
  created_at:      string | null
}

export type ContextScalar = string | number | boolean | null

export interface VisibleItem extends BridgeRef {
  summary?: Record<string, ContextScalar>
}

export interface SelectedText {
  text:   string
  source: BridgeRef
}

export interface WorkspaceContext {
  vault_id?:  number | null
  module?:    string | null
  page?:      string | null
  open?:      BridgeRef[]
  selection?: { refs: BridgeRef[]; text?: SelectedText } | null
  visible?:   { items: VisibleItem[]; total?: number } | null
  filters?:   Record<string, ContextScalar | ContextScalar[]>
  state?:     Record<string, ContextScalar>
}

export interface ContextReply {
  status?:  'ok' | 'stale' | 'resync'
  window:   string | null
  version?: number
  code?:    string
  message?: string
  details?: unknown
}

export interface DeltaEvent {
  message_id:      number
  conversation_id: number
  offset:          number
  text:            string
}
