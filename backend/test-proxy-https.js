import http from 'http';
const req = http.request({
  host: '127.0.0.1',
  port: 8080,
  method: 'CONNECT',
  path: 'google.com:443'
});
req.on('connect', (res, socket, head) => {
  socket.write('GET / HTTP/1.1\r\nHost: google.com\r\n\r\n');
  socket.on('data', c => { console.log('HTTPS Proxy Got Chunk', c.length); process.exit(0); });
  setTimeout(() => { console.log('Timeout!'); process.exit(1); }, 3000);
});
req.end();
