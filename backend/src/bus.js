/**
 * Event bus – decouples proxy.js from index.js to avoid circular imports.
 * proxy.js emits events; index.js listens and broadcasts to Socket.io.
 */
import { EventEmitter } from 'events';
export const bus = new EventEmitter();
bus.setMaxListeners(50);
