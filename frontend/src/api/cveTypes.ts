/**
 * New CVEs (`GET /cves/recent`): how many were published in the last 7
 * and 30 days, and the latest ones, those naming a technology of the
 * inventory first. The shapes are the backend's own.
 */

export type { RecentCve, RecentCves } from './generated/schema'
