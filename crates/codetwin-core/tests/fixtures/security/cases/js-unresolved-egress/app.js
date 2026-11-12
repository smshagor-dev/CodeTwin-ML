function handler(req, res) {
  const u = req.query.u;
  fetch('https://external.example.com/' + u);
}
module.exports = handler;
