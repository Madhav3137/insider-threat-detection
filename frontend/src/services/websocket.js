/**
 * SentinelAI Real-Time WebSocket Client
 *
 * Connects to /api/v1/ws/alerts to stream live threat alerts and status mutations.
 * Implements exponential backoff reconnects, connection state reporting,
 * and resilient error handling without leaking tokens or secrets.
 */

export const ConnectionState = {
  DISCONNECTED: 'DISCONNECTED',
  CONNECTING: 'CONNECTING',
  CONNECTED: 'CONNECTED',
  RECONNECTING: 'RECONNECTING',
};

class WebSocketService {
  constructor() {
    this.socket = null;
    this.state = ConnectionState.DISCONNECTED;
    this.token = null;
    this.reconnectAttempts = 0;
    this.maxReconnectAttempts = 10;
    this.reconnectTimer = null;
    this.listeners = new Set();
    this.statusListeners = new Set();
    this.explicitDisconnect = false;
    this.backoffDelays = [1000, 2000, 3000, 5000, 10000];
  }

  getWebSocketUrl(token) {
    if (import.meta.env.VITE_WS_URL) {
      return `${import.meta.env.VITE_WS_URL}/api/v1/ws/alerts?token=${encodeURIComponent(token)}`;
    }
    const isSecure = window.location.protocol === 'https:';
    const wsProto = isSecure ? 'wss:' : 'ws:';
    return `${wsProto}//${window.location.host}/api/v1/ws/alerts?token=${encodeURIComponent(token)}`;
  }

  setState(newState) {
    if (this.state !== newState) {
      this.state = newState;
      this.statusListeners.forEach((listener) => {
        try {
          listener(newState);
        } catch (err) {
          console.error('[WebSocket] Error in status listener:', err);
        }
      });
    }
  }

  connect(token) {
    if (!token) {
      this.token = localStorage.getItem('sentinel_token');
    } else {
      this.token = token;
    }

    if (!this.token) {
      this.setState(ConnectionState.DISCONNECTED);
      return;
    }

    // Prevent duplicate connections if already connected or connecting
    if (this.socket && (this.socket.readyState === WebSocket.OPEN || this.socket.readyState === WebSocket.CONNECTING)) {
      return;
    }

    this.explicitDisconnect = false;
    this.setState(this.reconnectAttempts > 0 ? ConnectionState.RECONNECTING : ConnectionState.CONNECTING);

    const wsUrl = this.getWebSocketUrl(this.token);

    try {
      this.socket = new WebSocket(wsUrl);

      this.socket.onopen = () => {
        this.reconnectAttempts = 0;
        this.setState(ConnectionState.CONNECTED);
      };

      this.socket.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          this.listeners.forEach((listener) => {
            try {
              listener(data);
            } catch (err) {
              console.error('[WebSocket] Error in message listener:', err);
            }
          });
        } catch (err) {
          // Handle non-JSON message (e.g. pong)
          if (event.data === 'pong') return;
          console.warn('[WebSocket] Received non-JSON message:', event.data);
        }
      };

      this.socket.onerror = (error) => {
        console.warn('[WebSocket] Connection encountered error:', error);
      };

      this.socket.onclose = (event) => {
        this.socket = null;

        if (this.explicitDisconnect) {
          this.setState(ConnectionState.DISCONNECTED);
          return;
        }

        // 1008 = Policy violation / Unauthorized
        if (event.code === 1008) {
          console.warn('[WebSocket] Authentication rejected (code 1008). Reconnect aborted.');
          this.setState(ConnectionState.DISCONNECTED);
          return;
        }

        this.scheduleReconnect();
      };
    } catch (err) {
      console.error('[WebSocket] Failed to initialize WebSocket:', err);
      this.scheduleReconnect();
    }
  }

  scheduleReconnect() {
    if (this.explicitDisconnect) return;

    if (this.reconnectAttempts >= this.maxReconnectAttempts) {
      console.warn('[WebSocket] Maximum reconnection attempts reached.');
      this.setState(ConnectionState.DISCONNECTED);
      return;
    }

    this.setState(ConnectionState.RECONNECTING);
    const delay = this.backoffDelays[Math.min(this.reconnectAttempts, this.backoffDelays.length - 1)];
    this.reconnectAttempts += 1;

    clearTimeout(this.reconnectTimer);
    this.reconnectTimer = setTimeout(() => {
      this.connect(this.token);
    }, delay);
  }

  disconnect() {
    this.explicitDisconnect = true;
    clearTimeout(this.reconnectTimer);
    if (this.socket) {
      try {
        this.socket.close(1000, 'Client disconnected');
      } catch (e) {
        // ignore
      }
      this.socket = null;
    }
    this.setState(ConnectionState.DISCONNECTED);
  }

  subscribe(messageHandler) {
    this.listeners.add(messageHandler);
    return () => {
      this.listeners.delete(messageHandler);
    };
  }

  onStatusChange(statusHandler) {
    this.statusListeners.add(statusHandler);
    // Immediately emit current state to new subscriber
    statusHandler(this.state);
    return () => {
      this.statusListeners.delete(statusHandler);
    };
  }
}

export const websocketService = new WebSocketService();
