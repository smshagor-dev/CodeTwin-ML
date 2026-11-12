import { useEffect, useMemo, useState } from "react";

import { workspaceApi } from "../api";
import { Icon } from "../Icon";
import type { FilePageCursor, SourceFileRecord, SymbolRecord } from "../types";
import { EmptyState, PageHeader, Panel, ProjectSelect, StatusBadge, shortPath } from "../ui";
import { useWorkspace } from "../WorkspaceContext";

const FILE_PAGE_SIZE = 250;
const SYMBOL_PAGE_SIZE = 500;

export function CodeAnalysisPage() {
  const { projects, activeProjectId, setActiveProjectId, activeProject, reindexProject, operation, setToast } = useWorkspace();
  const [files, setFiles] = useState<SourceFileRecord[]>([]);
  const [symbols, setSymbols] = useState<SymbolRecord[]>([]);
  const [query, setQuery] = useState(() => new URLSearchParams(window.location.hash.split("?")[1] ?? "").get("q") ?? "");
  const [kind, setKind] = useState("all");
  const [selectedFileId, setSelectedFileId] = useState<string | null>(null);
  const [cursor, setCursor] = useState<FilePageCursor | null>(null);
  const [nextCursor, setNextCursor] = useState<FilePageCursor | null>(null);
  const [history, setHistory] = useState<(FilePageCursor | null)[]>([]);
  const [loading, setLoading] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const [symbolLoading, setSymbolLoading] = useState(false);

  useEffect(() => {
    const syncQuery = () => {
      setQuery(new URLSearchParams(window.location.hash.split("?")[1] ?? "").get("q") ?? "");
    };
    window.addEventListener("hashchange", syncQuery);
    return () => window.removeEventListener("hashchange", syncQuery);
  }, []);

  useEffect(() => {
    setCursor(null);
    setHistory([]);
    setSelectedFileId(null);
  }, [activeProjectId]);

  useEffect(() => {
    let active = true;
    if (!activeProjectId) {
      setFiles([]);
      setSymbols([]);
      setNextCursor(null);
      return;
    }
    setLoading(true);
    workspaceApi.listIndexedFilePage(activeProjectId, null, cursor, FILE_PAGE_SIZE)
      .then((page) => {
        if (!active) return;
        setFiles(page.files);
        setNextCursor(page.next_cursor);
        setSelectedFileId(page.files[0]?.id ?? null);
      })
      .catch((error: unknown) => {
        if (!active) return;
        setFiles([]);
        setNextCursor(null);
        setToast({ tone: "error", message: "Could not load indexed files: " + String(error) });
      })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [activeProjectId, cursor, refreshKey, setToast]);

  useEffect(() => {
    let active = true;
    if (!selectedFileId) {
      setSymbols([]);
      return;
    }
    setSymbolLoading(true);
    workspaceApi.listFileSymbols(selectedFileId, SYMBOL_PAGE_SIZE)
      .then((result) => { if (active) setSymbols(result); })
      .catch((error: unknown) => {
        if (active) { setSymbols([]); setToast({ tone: "error", message: "Could not load symbols: " + String(error) }); }
      })
      .finally(() => { if (active) setSymbolLoading(false); });
    return () => { active = false; };
  }, [selectedFileId, setToast]);

  const filteredSymbols = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return symbols.filter((symbol) =>
      (kind === "all" || symbol.kind === kind)
      && (!normalized || symbol.name.toLowerCase().includes(normalized) || (symbol.qualified_name?.toLowerCase().includes(normalized) ?? false)),
    );
  }, [kind, query, symbols]);

  const languages = useMemo(() => {
    const counts = new Map<string, number>();
    for (const file of files) counts.set(file.language ?? "Unknown", (counts.get(file.language ?? "Unknown") ?? 0) + 1);
    return [...counts.entries()].sort((left, right) => right[1] - left[1]);
  }, [files]);

  const kindCount = (value: string) => symbols.filter((symbol) => symbol.kind === value).length;
  const selectedFile = files.find((file) => file.id === selectedFileId) ?? null;

  function nextPage() {
    if (loading || !nextCursor) return;
    setHistory((current) => [...current, cursor]);
    setCursor(nextCursor);
  }

  function previousPage() {
    if (loading || history.length === 0) return;
    setCursor(history[history.length - 1]);
    setHistory((current) => current.slice(0, -1));
  }

  if (!projects.length) {
    return <><PageHeader eyebrow="PERSISTED SOURCE INDEX" title="Code Analysis" description="Browse Tree-sitter files and symbols from the existing CodeTwin index."/>
      <EmptyState icon="code" title="Index a project first" description="Code Analysis reads the persistent project index. Add a local project folder from Projects or Dashboard."/></>;
  }

  return (
    <div>
      <PageHeader
        eyebrow="PERSISTED SOURCE INDEX"
        title="Code Analysis"
        description="Browse the complete project index in fixed-memory pages. Counts on this screen do not imply security scan coverage."
        actions={<div className="ws-header-tools"><ProjectSelect projects={projects} value={activeProjectId} onChange={setActiveProjectId}/>{activeProject && <button className="ws-button ws-button-secondary" disabled={operation !== null} onClick={() => void reindexProject(activeProject).then(() => { setHistory([]); setCursor(null); setRefreshKey((value) => value + 1); })}><Icon name="refresh"/>Re-index</button>}</div>}
      />

      <section className="ws-analysis-metrics">
        <div><span><Icon name="file"/></span><strong>{(activeProject?.file_count ?? files.length).toLocaleString()}</strong><small>Total indexed files</small></div>
        <div><span><Icon name="function"/></span><strong>{kindCount("function") + kindCount("method")}</strong><small>Selected file functions</small></div>
        <div><span><Icon name="class"/></span><strong>{kindCount("class")}</strong><small>Selected file classes</small></div>
        <div><span><Icon name="interface"/></span><strong>{kindCount("interface") + kindCount("type")}</strong><small>Selected file types</small></div>
      </section>

      <div className="ws-analysis-layout">
        <Panel title="Files" action={<span className="ws-count">{languages.length} languages in current page</span>}>
          <label className="ws-search-field"><Icon name="search" size={18}/><input aria-label="Filter loaded file and symbols" placeholder="Filter current page…" value={query} onChange={(event) => setQuery(event.target.value)}/></label>
          <p className="ws-form-help">Path filtering here covers the current page. Search across all indexed paths from Workspace → Project scope.</p>
          <div className="ws-language-strip">{languages.slice(0, 8).map(([language, count]) => <span key={language}>{language}<b>{count}</b></span>)}</div>
          <div className="ws-file-list">
            {files.filter((file) => !query.trim() || file.relative_path.toLowerCase().includes(query.trim().toLowerCase())).map((file) => (
              <button key={file.id} className={file.id === selectedFileId ? "selected" : ""} onClick={() => setSelectedFileId(file.id)}>
                <Icon name="file" size={17}/><span><strong title={file.relative_path}>{shortPath(file.relative_path, 46)}</strong><small>{file.language ?? "Unknown"} · {file.parse_state ?? "state unavailable"}</small></span>
              </button>
            ))}
          </div>
          <div className="ws-button-row">
            <span className="ws-count">Page {history.length + 1} · {files.length} files</span>
            <button className="ws-button ws-button-secondary" disabled={loading || history.length === 0} onClick={previousPage}>Previous</button>
            <button className="ws-button ws-button-secondary" disabled={loading || !nextCursor} onClick={nextPage}>Next</button>
          </div>
        </Panel>

        <Panel title={selectedFile ? "Symbols · " + selectedFile.relative_path : "Symbols"} action={
          <select aria-label="Filter symbol kind" value={kind} onChange={(event) => setKind(event.target.value)}>
            <option value="all">All kinds</option><option value="function">Functions</option><option value="method">Methods</option><option value="class">Classes</option><option value="interface">Interfaces</option><option value="type">Types</option>
          </select>
        }>
          {loading || symbolLoading ? <p className="ws-inline-empty">Loading persistent index…</p> : (
            <div className="ws-symbol-list">
              {filteredSymbols.map((symbol) => (
                <div key={symbol.id}>
                  <span className="ws-symbol-kind">{symbol.kind}</span>
                  <p><strong>{symbol.qualified_name ?? symbol.name}</strong><small>line {symbol.start_line}:{symbol.start_column} – {symbol.end_line}:{symbol.end_column}</small></p>
                </div>
              ))}
              {!filteredSymbols.length && <p className="ws-inline-empty">No symbols match the current file, search, and type filters.</p>}
              {symbols.length === SYMBOL_PAGE_SIZE && <p className="ws-inline-empty">Displaying the first {SYMBOL_PAGE_SIZE} symbols in this file; additional symbols need their own page.</p>}
            </div>
          )}
          {selectedFile && <div className="ws-file-meta"><StatusBadge status={selectedFile.parse_state}/><span>{selectedFile.byte_size.toLocaleString()} bytes</span><span>{selectedFile.ast_root_kind ?? "AST root unavailable"}</span></div>}
        </Panel>
      </div>
    </div>
  );
}
