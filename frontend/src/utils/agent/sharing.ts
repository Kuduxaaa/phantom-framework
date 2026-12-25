/**
 * What a message to a model provider shares, decided before it is sent:
 * sending the first message of a conversation is the confirmation (the
 * conversation records it); a message attaching sensitive references
 * (captured traffic, WebSocket frames, Repeater sends, files) needs its
 * own approval, unless the user uploaded the file into the conversation.
 * References are sent as ids only, never content.
 */

import type { AgentRead } from '@/api/connectionsTypes'
import type { BridgeRef, Conversation } from '@/api/bridgeTypes'
import { refKey, type AttachedRef } from './refs'

export const SENSITIVE_KINDS = ['flow', 'ws_session', 'ws_frame', 'repeater_send', 'file']

/**
 * Whether the agent is a model provider Phantom calls itself.
 */
export function isProviderAgent(agent: AgentRead | undefined | null): boolean {
  return Boolean(agent && agent.connection_type === 'provider' && agent.provider)
}

/**
 * What the agent is called in a conversation. A model Phantom runs itself
 * is Phantom, whatever its connection is named (the model picker says
 * which model answers); an external agent keeps its own name.
 */
export function agentTitle(agent: AgentRead | undefined | null): string | null {
  if (!agent) {
    return null
  }

  return isProviderAgent(agent) ? 'Phantom' : agent.display_name
}

/**
 * The sensitive references among some.
 */
export function sensitiveRefs(refs: BridgeRef[]): BridgeRef[] {
  return refs.filter((ref) => SENSITIVE_KINDS.includes(ref.kind))
}

/**
 * Whether every sensitive reference is a file uploaded into this message.
 */
export function onlyUploads(refs: BridgeRef[], attached: AttachedRef[]): boolean {
  const uploads = new Set(attached.filter((ref) => ref.uploaded).map(refKey))
  const sensitive = sensitiveRefs(refs)

  return sensitive.length > 0 && sensitive.every((ref) => uploads.has(refKey(ref)))
}

/**
 * Why a send to a provider must be confirmed first, if it must.
 */
export function confirmReason(_conversation: Conversation | null, refs: BridgeRef[]): 'sensitive' | null {
  return sensitiveRefs(refs).length ? 'sensitive' : null
}
