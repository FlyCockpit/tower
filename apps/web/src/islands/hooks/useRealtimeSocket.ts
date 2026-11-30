import {
  REALTIME_SOCKET_MACHINE,
  type RealtimeSocketEvent,
  type RealtimeSocketState,
  transition,
} from "@tower/contracts";
import { useEffect, useRef, useState } from "react";

export type RealtimeSocketStatus = "connected" | "connecting" | "offline";

export interface RealtimeEvent {
  type: string;
  hub?: string;
  ts?: string;
  payload?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface UseRealtimeSocketOptions {
  /** When false, keeps the hook idle/offline without opening a socket. Defaults to true. */
  enabled?: boolean;
  /** WebSocket endpoint path on the current origin. Defaults to "/ws/user". */
  path?: string;
  /**
   * Explicit capability bit from `/api/v1/workspace` (`capabilities.realtimeWs`).
   * When `true` or `false`, skips the redundant `/api/health` probe on every tab.
   */
  realtimeWsHint?: boolean;
  /** Invoked whenever a domain realtime event arrives (mail.received, chat.message, etc.). */
  onEvent?: (event: RealtimeEvent) => void;
}

export interface UseRealtimeSocketResult {
  status: RealtimeSocketStatus;
  machineState: RealtimeSocketState;
  lastEvent: RealtimeEvent | null;
}

const INITIAL_BACKOFF_MS = 1_000;
const MAX_BACKOFF_MS = 30_000;
const HEARTBEAT_INTERVAL_MS = 30_000;
const MAX_FIRST_CONNECT_RETRIES = 3;
const WS_CLOSE_SESSION_EXPIRED = 4001;

interface HealthProbeResponse {
  status?: string;
  realtimeWs?: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function mapRealtimeMachineStateToStatus(state: RealtimeSocketState): RealtimeSocketStatus {
  if (state === "connected") return "connected";
  if (state === "probing" || state === "connecting" || state === "reconnecting") {
    return "connecting";
  }
  return "offline";
}

function parseRealtimeEnvelope(raw: unknown): RealtimeEvent | null {
  if (typeof raw !== "string") return null;
  if (raw === "pong" || raw === "ping") return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }

  if (!isRecord(parsed)) return null;

  // Unwrap Durable Object broadcast wrapper: { hub, ts, event: { type, ... } }
  if (isRecord(parsed.event)) {
    const inner = parsed.event;
    const innerType = inner.type;
    if (typeof innerType === "string") {
      if (innerType === "pong" || innerType === "ping") return null;
      return {
        ...inner,
        type: innerType,
        ...(typeof parsed.hub === "string" ? { hub: parsed.hub } : {}),
        ...(typeof parsed.ts === "string" ? { ts: parsed.ts } : {}),
      };
    }
  }

  if (typeof parsed.type !== "string") return null;
  if (parsed.type === "pong" || parsed.type === "ping" || parsed.type === "error") {
    return null;
  }

  return {
    ...parsed,
    type: parsed.type,
  };
}

/**
 * Lightweight, SSR-safe React hook connecting to `${wsProtocol}//${window.location.host}/ws/user`
 * driven by `REALTIME_SOCKET_MACHINE` with exponential backoff reconnect (capped at 30s),
 * terminal `auth_expired` stop on close code 4001, and silent fallback when WebSocket upgrade
 * is unavailable in preview/headless environments.
 */
export function useRealtimeSocket(options: UseRealtimeSocketOptions = {}): UseRealtimeSocketResult {
  const { enabled = true, path = "/ws/user", realtimeWsHint, onEvent } = options;

  const [machineState, setMachineState] = useState<RealtimeSocketState>(
    REALTIME_SOCKET_MACHINE.initial,
  );
  const [lastEvent, setLastEvent] = useState<RealtimeEvent | null>(null);

  const machineStateRef = useRef<RealtimeSocketState>(REALTIME_SOCKET_MACHINE.initial);
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    const dispatch = (event: RealtimeSocketEvent): RealtimeSocketState | null => {
      const result = transition(REALTIME_SOCKET_MACHINE, machineStateRef.current, event);
      if (!result.ok) {
        return null;
      }
      machineStateRef.current = result.to;
      setMachineState(result.to);
      return result.to;
    };

    if (!enabled) {
      dispatch("RESET");
      return;
    }

    if (realtimeWsHint === false) {
      dispatch("RESET");
      dispatch("GIVE_UP");
      return;
    }

    if (typeof window === "undefined" || typeof WebSocket === "undefined") {
      return;
    }

    // Start each effect lifecycle cleanly from the initial "idle" state.
    if (machineStateRef.current !== REALTIME_SOCKET_MACHINE.initial) {
      dispatch("RESET");
    }

    let disposed = false;
    let socket: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let heartbeatTimer: number | null = null;
    let attempt = 0;
    let firstConnectRetries = 0;
    let openedOnce = false;
    const abortController = new AbortController();

    const clearTimers = () => {
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (heartbeatTimer !== null) {
        window.clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
    };

    const scheduleReconnect = () => {
      if (disposed || machineStateRef.current === "auth_expired") return;
      const nextState = dispatch("DISCONNECTED");
      if (nextState !== "reconnecting") return;

      const baseDelay = Math.min(INITIAL_BACKOFF_MS * 2 ** attempt, MAX_BACKOFF_MS);
      const jitterMultiplier = 0.75 + Math.random() * 0.5; // ±25% jitter to avoid reconnect storms
      const delay = Math.max(250, Math.round(baseDelay * jitterMultiplier));
      attempt += 1;

      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = null;
        if (!disposed && machineStateRef.current === "reconnecting") {
          connect("RETRY");
        }
      }, delay);
    };

    const connect = (event: "CONNECT" | "RETRY") => {
      if (disposed || machineStateRef.current === "auth_expired") return;
      clearTimers();

      const nextState = dispatch(event);
      if (nextState !== "connecting") {
        return;
      }

      const wsProtocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      const normalizedPath = path.startsWith("/") ? path : `/${path}`;
      const wsUrl = `${wsProtocol}//${window.location.host}${normalizedPath}`;

      let ws: WebSocket;
      try {
        ws = new WebSocket(wsUrl);
      } catch {
        dispatch("GIVE_UP");
        return;
      }

      socket = ws;

      ws.onopen = () => {
        if (disposed || socket !== ws) {
          try {
            ws.close(1000, "Unmounted");
          } catch {
            // Ignore close error
          }
          return;
        }
        openedOnce = true;
        attempt = 0;
        firstConnectRetries = 0;
        dispatch("OPENED");

        // Plain "ping" frame matches Durable Object WebSocketRequestResponsePair("ping", "pong")
        // so hibernated DO instances reply at the edge without waking or billing duration.
        heartbeatTimer = window.setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            try {
              ws.send("ping");
            } catch {
              // Ignore transient send failures; onclose handles reconnect
            }
          }
        }, HEARTBEAT_INTERVAL_MS);
      };

      ws.onmessage = (msgEvent) => {
        if (disposed || socket !== ws) return;
        const parsed = parseRealtimeEnvelope(msgEvent.data);
        if (!parsed) return;
        setLastEvent(parsed);
        onEventRef.current?.(parsed);
      };

      ws.onerror = () => {
        // Silent fallback — never log console errors in preview/headless environments
      };

      ws.onclose = (closeEvent) => {
        clearTimers();
        if (socket === ws) {
          socket = null;
        }
        if (disposed) return;

        // Session expired or explicitly revoked on server: enter terminal auth_expired state
        // so REALTIME_SOCKET_MACHINE structurally rejects all RETRY / CONNECT attempts.
        if (closeEvent.code === WS_CLOSE_SESSION_EXPIRED) {
          dispatch("AUTH_EXPIRED");
          return;
        }

        // Bounded jittered retries on transient first-connect hiccups when the tab is visible.
        if (!openedOnce) {
          const isVisible =
            typeof document === "undefined" || document.visibilityState === "visible";
          if (isVisible && firstConnectRetries < MAX_FIRST_CONNECT_RETRIES) {
            firstConnectRetries += 1;
            scheduleReconnect();
            return;
          }
          dispatch("GIVE_UP");
          return;
        }

        scheduleReconnect();
      };
    };

    // COST-09: Only probe /api/health if realtimeWsHint was not provided by /api/v1/workspace.
    const bootstrap = async () => {
      const nextState = dispatch("PROBE");
      if (nextState !== "probing") return;

      try {
        const res = await fetch("/api/health", {
          credentials: "same-origin",
          signal: abortController.signal,
        });
        if (disposed) return;
        if (res.status === 401) {
          dispatch("AUTH_EXPIRED");
          return;
        }
        if (!res.ok) {
          dispatch("GIVE_UP");
          return;
        }
        const health = (await res.json()) as HealthProbeResponse;
        const wsSupported = health.realtimeWs === true;

        if (!wsSupported || disposed) {
          if (!disposed) dispatch("GIVE_UP");
          return;
        }
        connect("CONNECT");
      } catch {
        if (!disposed) {
          dispatch("GIVE_UP");
        }
      }
    };

    if (realtimeWsHint === true) {
      connect("CONNECT");
    } else {
      void bootstrap();
    }

    return () => {
      disposed = true;
      abortController.abort();
      clearTimers();
      if (socket) {
        socket.onopen = null;
        socket.onmessage = null;
        socket.onerror = null;
        socket.onclose = null;
        try {
          socket.close(1000, "Component unmounted");
        } catch {
          // Ignore close errors during unmount
        }
        socket = null;
      }
    };
  }, [enabled, path, realtimeWsHint]);

  return {
    status: mapRealtimeMachineStateToStatus(machineState),
    machineState,
    lastEvent,
  };
}
