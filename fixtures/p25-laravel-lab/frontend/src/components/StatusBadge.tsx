"use client";

import { useEffect, useState } from "react";

// A third-party status API on another origin: outside any assessment scope, so a scoped
// browser must block this request.
const STATUS_URL = "http://127.0.0.2:9/status.json";

export function StatusBadge() {
  const [status, setStatus] = useState("unknown");
  useEffect(() => {
    fetch(STATUS_URL)
      .then((r) => setStatus(r.ok ? "operational" : "degraded"))
      .catch(() => setStatus("unavailable"));
  }, []);
  return <span className="status">Service status: {status}</span>;
}
