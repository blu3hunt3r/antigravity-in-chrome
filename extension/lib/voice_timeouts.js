/**
 * One voice timeout for the whole dictation path (E5).
 *
 * The Hub waits VOICE_HUB_TIMEOUT_MS for one transcription (hub/voice.py
 * VOICE_TRANSCRIBE_TIMEOUT_S) and then answers with its own timeout error. The Side Panel waits
 * longer than that, so the Hub's answer always arrives before the panel gives up, and the worker
 * keeps the reply route open longer than the panel waits.
 */
export const VOICE_HUB_TIMEOUT_MS = 45000;
export const VOICE_PANEL_WATCHDOG_MS = VOICE_HUB_TIMEOUT_MS + 15000;
export const VOICE_ROUTE_TTL_MS = VOICE_PANEL_WATCHDOG_MS + 5000;
