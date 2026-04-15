import http from 'http';
const req = http.request({
  host: '127.0.0.1',
  port: 8080,
  method: 'GET',
  path: 'http://example.com/'
}, res => {
  let data = '';
  res.on('data', c => data+=c);
  res.on('end', () => console.log('Proxy Done!', data.length, 'bytes'));
});
req.end();
