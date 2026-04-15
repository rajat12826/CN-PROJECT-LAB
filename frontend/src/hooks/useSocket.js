import { useState, useEffect, useRef, useCallback } from 'react';
import { io } from 'socket.io-client';

const URL = import.meta.env.VITE_API_URL || 'http://localhost:3001';
const MAX  = 500;

export function useSocket() {
  const [connected,   setConnected]   = useState(false);
  const [packets,     setPackets]     = useState([]);
  const [stats,       setStats]       = useState({ total:0,bytes:0,http:0,https:0,safe:0,suspicious:0,malicious:0,uptime:0,activeConnections:0 });
  const [throughput,  setThroughput]  = useState([]); // [{t, bytes, count}]
  const flashIds    = useRef(new Set());

  const addTP = useCallback((bytes) => {
    setThroughput(prev => {
      const sec = new Date().toLocaleTimeString([], { hour12: false });
      const last = prev[prev.length - 1];
      if (last && last.t === sec) return prev.map((d,i) => i===prev.length-1 ? { ...d, bytes: d.bytes+bytes, count: d.count+1 } : d);
      return [...prev, { t: sec, bytes, count: 1 }].slice(-60);
    });
  }, []);

  useEffect(() => {
    const socket = io(URL, { reconnection: true, reconnectionDelay: 1000, transports: ['websocket','polling'] });
    socket.on('connect',         () => setConnected(true));
    socket.on('disconnect',      () => setConnected(false));
    socket.on('stats:snapshot',  s  => setStats(s));
    socket.on('stats:update',    s  => setStats(s));
    socket.on('packet', pkt => {
      flashIds.current.add(pkt.id);
      setTimeout(() => flashIds.current.delete(pkt.id), 600);
      setPackets(prev => [pkt, ...prev].slice(0, MAX));
      addTP(pkt.size || 0);
    });
    return () => socket.disconnect();
  }, [addTP]);

  return { connected, packets, stats, throughput, flashIds };
}
