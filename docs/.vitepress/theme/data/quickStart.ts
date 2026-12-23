/**
 * One way of installing Phantom, as a tab under the hero.
 */
export interface InstallTab {
  id      : 'windows' | 'unix' | 'docker'
  label   : string
  command : string
}

const site = 'https://kuduxaaa.github.io/phantom-framework'

/**
 * Commands as documented in Getting started, each one complete line.
 */
export const quickStart: InstallTab[] = [
  { id: 'windows', label: 'Windows',       command: `irm ${site}/install.ps1 | iex` },
  { id: 'unix',    label: 'Linux, macOS',  command: `curl -fsSL ${site}/install.sh | sh` },
  { id: 'docker',  label: 'Docker',        command: 'docker compose up --build' },
]
