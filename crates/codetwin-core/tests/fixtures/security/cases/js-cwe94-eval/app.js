function handler(req, res) {
  const code = req.body.code;
  return eval(code);
}
module.exports = handler;
