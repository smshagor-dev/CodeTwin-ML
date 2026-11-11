const cp = require('child_process');
function handler(req, res) {
  const name = req.query.name;
  cp.exec('ping ' + name);
}
module.exports = handler;
