const cp = require('child_process');
function handler(req, res) {
  cp.exec('ls -la');
}
module.exports = handler;
