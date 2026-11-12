const fs = require('fs');
function handler(req, res) {
  const path = req.query.path;
  fs.readFile(path, 'utf8', function (e, d) {});
}
module.exports = handler;
