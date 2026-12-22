"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertIcon, CheckIcon, ChevronIcon, CloseIcon, CodeIcon, CopyIcon,
  DownloadIcon, FileIcon, LockIcon, ScanIcon, ShieldIcon, UploadIcon, UserIcon,
} from "./icons";
import UsersPanel from "./UsersPanel";
import PasswordDialog from "./PasswordDialog";
import SonarLite from "./SonarLite";
import ScanDetails from "./ScanDetails";
import type { AuthUser } from "../lib/auth";
import { languageLabels, supportedLanguageCount, ruleCount, type Finding, type ScanResult, type Severity } from "../lib/sast-engine";
import { demoCode } from "../lib/demo-code";
import { appVersion } from "../lib/version";
import { type SonarResult } from "../lib/sonar-lite";
import type { SecretScanResult } from "../lib/secret-scanner";
import { COMMIT_HASH_PATTERN, parseScanMetadata, type ScanMetadata } from "../lib/scan-metadata";
import { buildScanJsonReport, type RecordedScan } from "../lib/scan-report";
import {
  acceptedSourceExtensions, extractZip, isSupportedSourceFile, MAX_ARCHIVE_BYTES, MAX_SOURCE_FILE_BYTES, type SourceFile,
} from "../lib/archive";

const severities: Array<Severity | "all"> = ["all", "critical", "high", "medium", "low"];
const RELEASE_PATTERN = /^[A-Za-z]{2,4}-(?:[1-9][0-9]{0,3})$/;
const PREVIEW_LENGTH = 100_000;
const PREVIEW_LINES = 500;
const FINDINGS_PER_PAGE = 50;
const SAVE_TIMEOUT_MS = 30_000;
const MIN_SCAN_DISPLAY_MS = 3_000;
function runAnalysis<T>(payload: object): Promise<T> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("../lib/scan-worker.ts", import.meta.url), { type: "module" });
    worker.onmessage = (event: MessageEvent<{ result?: T; error?: string }>) => {
      worker.terminate();
      if (event.data.error) reject(new Error(event.data.error));
      else resolve(event.data.result as T);
    };
    worker.onerror = (event) => { worker.terminate(); reject(new Error(event.message)); };
    worker.postMessage(payload);
  });
}
type HistoricalScan = ScanMetadata & {
  id: string; projectName: string; release: string; language: string; scannedLines: number;
  durationMs: number; filesScanned: number; summary: ScanResult["summary"]; createdAt: string;
};
const severityLabels: Record<Severity | "all", string> = {
  all: "Все", critical: "Критические", high: "Высокие", medium: "Средние", low: "Низкие", info: "Инфо",
};

function formatBytes(bytes: number) {
  if (bytes < 1024) return `${bytes} Б`;
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} МБ`;
  return `${(bytes / 1024).toFixed(bytes > 10240 ? 0 : 1)} КБ`;
}

function ScoreRing({ score }: { score: number }) {
  const color = score >= 85 ? "#15936c" : score >= 60 ? "#dd8a24" : "#e24d4d";
  return (
    <div className="score-ring" style={{ "--score": score, "--score-color": color } as React.CSSProperties}>
      <div><strong>{score}</strong><span>/ 100</span></div>
    </div>
  );
}

function FindingCard({ finding, expanded, onToggle }: { finding: Finding; expanded: boolean; onToggle: () => void }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    await navigator.clipboard.writeText(finding.snippet);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1200);
  };
  return (
    <article className={`finding-card finding-${finding.severity}`}>
      <button className="finding-summary" onClick={onToggle} aria-expanded={expanded}>
        <span className="severity-marker"><AlertIcon size={16} /></span>
        <span className="finding-main">
          <span className="finding-title-row">
            <strong>{finding.title}</strong>
            <span className={`severity-pill ${finding.severity}`}>{severityLabels[finding.severity]}</span>
          </span>
          <span className="finding-meta">
            <code>{finding.ruleId}</code>{finding.filename && <span className="finding-file">{finding.filename}</span>}<span>{finding.cwe}</span><span>{finding.category}</span><span>строка {finding.line}</span><span>уверенность: {finding.confidence === "high" ? "высокая" : "средняя"}</span>
          </span>
        </span>
        <ChevronIcon className={expanded ? "chevron expanded" : "chevron"} size={18} />
      </button>
      {expanded && (
        <div className="finding-details">
          <p>{finding.description}</p>
          <div className="code-snippet"><span>{finding.line}</span><code>{finding.snippet}</code><button onClick={copy} aria-label="Копировать фрагмент"><CopyIcon size={15} />{copied ? "Скопировано" : "Копировать"}</button></div>
          <div className="recommendation"><CheckIcon size={17} /><div><strong>Как исправить</strong><p>{finding.recommendation}</p></div></div>
          <a href={finding.references[0]} target="_blank" rel="noreferrer">Открыть описание {finding.cwe} ↗</a>
        </div>
      )}
    </article>
  );
}

export default function SastWorkspace({ user }: { user: AuthUser }) {
  const inputRef = useRef<HTMLInputElement>(null);
  const resultsRef = useRef<HTMLDivElement>(null);
  const lineNumbersRef = useRef<HTMLDivElement>(null);
  const [code, setCode] = useState("");
  const [filename, setFilename] = useState("");
  const [fileSize, setFileSize] = useState(0);
  const [language, setLanguage] = useState("auto");
  const [dragging, setDragging] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [sonarScanning, setSonarScanning] = useState(false);
  const [secretsScanning, setSecretsScanning] = useState(false);
  const [analysisRunning, setAnalysisRunning] = useState(false);
  const [scanProgress, setScanProgress] = useState<number | null>(null);
  const analysisRunningRef = useRef(false);
  const [secretsResult, setSecretsResult] = useState<SecretScanResult | null>(null);
  const [saving, setSaving] = useState(false);
  const [sonarResult, setSonarResult] = useState<RecordedScan<SonarResult> | null>(null);
  const [result, setResult] = useState<RecordedScan<ScanResult> | null>(null);
  const [filter, setFilter] = useState<Severity | "all">("all");
  const [findingsPage, setFindingsPage] = useState(0);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [notice, setNotice] = useState("");
  const [archiveFiles, setArchiveFiles] = useState<SourceFile[]>([]);
  const [archiveSkipped, setArchiveSkipped] = useState(0);
  const [activeSection, setActiveSection] = useState("overview");
  const [release, setRelease] = useState("");
  const [commitHash, setCommitHash] = useState("");
  const [selectedPractices, setSelectedPractices] = useState({ sast: true, sonar: true, secrets: true });
  const [historyQuery, setHistoryQuery] = useState("");
  const [history, setHistory] = useState<HistoricalScan[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [passwordOpen, setPasswordOpen] = useState(user.mustChangePassword);
  const sonarSources = useMemo(() => archiveFiles.length ? archiveFiles.map((file) => ({ name: file.name, code: file.code })) : [{ name: filename || "code.txt", code }], [archiveFiles, code, filename]);
  const preview = useMemo(() => {
    let end = Math.min(code.length, PREVIEW_LENGTH);
    let offset = 0;
    for (let line = 1; line < PREVIEW_LINES; line++) {
      const newline = code.indexOf("\n", offset);
      if (newline < 0 || newline >= end) break;
      offset = newline + 1;
      if (line === PREVIEW_LINES - 1) {
        const nextNewline = code.indexOf("\n", offset);
        if (nextNewline >= 0 && nextNewline < end) end = nextNewline;
      }
    }
    const text = code.slice(0, end);
    return { text, truncated: end < code.length, lineCount: text.split("\n").length };
  }, [code]);

  const navigateToSection = useCallback((section: string) => (event: React.MouseEvent<HTMLAnchorElement>) => {
    event.preventDefault();
    const target = document.getElementById(section);

    if (!target && section === "findings") {
      setNotice("Чтобы открыть находки, сначала загрузите код и запустите проверку.");
      setActiveSection("scanner");
      window.history.pushState(null, "", "#scanner");
      document.getElementById("scanner")?.scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }

    if (!target) return;
    setActiveSection(section);
    window.history.pushState(null, "", `#${section}`);
    target.scrollIntoView({ behavior: "smooth", block: "start" });
  }, []);

  useEffect(() => {
    const sections = ["overview", "history", "scanner", "sonar", "findings", "how", ...(user.role === "admin" ? ["users"] : [])]
      .map((id) => document.getElementById(id))
      .filter((section): section is HTMLElement => Boolean(section));
    const observer = new IntersectionObserver((entries) => {
      const visible = entries
        .filter((entry) => entry.isIntersecting)
        .sort((left, right) => right.intersectionRatio - left.intersectionRatio)[0];
      if (visible?.target.id) setActiveSection(visible.target.id);
    }, { rootMargin: "-20% 0px -55%", threshold: [0, 0.15, 0.5] });
    sections.forEach((section) => observer.observe(section));
    return () => observer.disconnect();
  }, [result, user.role]);

  const loadFile = useCallback(async (file: File) => {
    if (analysisRunningRef.current) return;
    const isZip = file.name.toLowerCase().endsWith(".zip");
    if (!isZip && !isSupportedSourceFile(file.name)) {
      setNotice("Этот формат пока не поддерживается. Выберите файл с исходным кодом.");
      return;
    }
    if ((!isZip && file.size > MAX_SOURCE_FILE_BYTES) || (isZip && file.size > MAX_ARCHIVE_BYTES)) {
      setNotice(isZip ? "ZIP-архив больше 210 МБ." : "Файл больше 100 МБ.");
      return;
    }
    try {
      if (isZip) {
        const extracted = extractZip(new Uint8Array(await file.arrayBuffer()));
        setArchiveFiles(extracted.files); setArchiveSkipped(extracted.skippedFiles);
        setCode(extracted.files[0].code); setLanguage("auto");
      } else {
        setArchiveFiles([]); setArchiveSkipped(0); setCode(await file.text());
      }
      setFilename(file.name); setFileSize(file.size); setResult(null); setSonarResult(null); setSecretsResult(null); setScanProgress(null); setCommitHash(""); setNotice("");
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Не удалось прочитать файл. Попробуйте выбрать его ещё раз.");
    }
  }, []);

  const analyze = async () => {
    if (!(archiveFiles.length ? archiveFiles.some((file) => file.code.trim()) : code.trim())) { setNotice("Добавьте исходный код или загрузите файл, чтобы начать анализ."); return; }
    if (!RELEASE_PATTERN.test(release)) { setNotice("Укажите релиз: 2–4 английские буквы, дефис и число от 1 до 9999. Например: test-456."); return; }
    if (commitHash.trim() && !COMMIT_HASH_PATTERN.test(commitHash.trim())) { setNotice("Укажите хеш коммита: 7–40 или 64 шестнадцатеричных символа."); return; }
    const metadata = parseScanMetadata({ commitHash: commitHash.trim() }, new Date().toISOString());
    const projectName = filename || "code.txt";
    setNotice(""); setScanning(true);
    let analysis: ScanResult;
    try {
      analysis = await runAnalysis<ScanResult>({ kind: "sast", files: archiveFiles.length ? archiveFiles : [{ name: projectName, code }], language: archiveFiles.length ? "auto" : language });
    } catch (error) {
      setNotice(error instanceof Error ? `Не удалось выполнить SAST: ${error.message}` : "Не удалось выполнить SAST.");
      setScanning(false);
      return false;
    }
    const next = { ...analysis, ...metadata, projectName, release };
    setResult(next); setExpanded(new Set(next.findings.slice(0, 2).map((finding) => finding.id)));
    setFilter("all"); setFindingsPage(0); setSaving(true);
    try {
      const response = await fetch("/api/scans", {
        method: "POST",
        signal: AbortSignal.timeout(SAVE_TIMEOUT_MS),
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          projectName, release: next.release, ...metadata, language: next.language,
          scannedLines: next.scannedLines, durationMs: next.durationMs,
          filesScanned: next.filesScanned, summary: next.summary, findings: next.findings, findingsTruncated: next.findingsTruncated,
        }),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
    } catch (error) {
      console.error("Failed to save scan", error);
      setNotice("\u0410\u043d\u0430\u043b\u0438\u0437 \u0437\u0430\u0432\u0435\u0440\u0448\u0451\u043d, \u043d\u043e \u0441\u043e\u0445\u0440\u0430\u043d\u0438\u0442\u044c \u0435\u0433\u043e \u0432 \u0438\u0441\u0442\u043e\u0440\u0438\u0438 \u043d\u0435 \u0443\u0434\u0430\u043b\u043e\u0441\u044c. \u041f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d\u0438\u0435 \u043a \u0431\u0430\u0437\u0435 \u0434\u0430\u043d\u043d\u044b\u0445.");
    } finally {
      setSaving(false);
      setScanning(false);
    }
    return true;
  };

  const analyzeSonar = async () => {
    if (!sonarSources.some((source) => source.code.trim())) { setNotice("Добавьте исходный код или загрузите файл, чтобы начать анализ."); return; }
    if (!RELEASE_PATTERN.test(release)) { setNotice("Укажите релиз: 2–4 английские буквы, дефис и число от 1 до 9999. Например: test-456."); return; }
    if (commitHash.trim() && !COMMIT_HASH_PATTERN.test(commitHash.trim())) { setNotice("Укажите хеш коммита: 7–40 или 64 шестнадцатеричных символа."); return; }
    const metadata = parseScanMetadata({ commitHash: commitHash.trim() }, new Date().toISOString());
    setNotice(""); setSonarScanning(true);
    let quality: SonarResult;
    try { quality = await runAnalysis<SonarResult>({ kind: "sonar", files: sonarSources }); }
    catch (error) {
      setNotice(error instanceof Error ? `Не удалось выполнить Sonar Lite: ${error.message}` : "Не удалось выполнить Sonar Lite.");
      setSonarScanning(false);
      return false;
    }
    const next = { ...quality, ...metadata, projectName: filename || "code.txt", release };
    setSonarResult(next);
    setSaving(true);
    try {
      const response = await fetch("/api/sonar-scans", {
        method: "POST", headers: { "content-type": "application/json" }, signal: AbortSignal.timeout(SAVE_TIMEOUT_MS),
        body: JSON.stringify({ projectName: next.projectName, release: next.release, ...metadata, result: next }),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
    } catch (error) {
      console.error("Failed to save Sonar scan", error);
      setNotice("Sonar Lite завершил проверку, но сохранить результат в истории не удалось. Проверьте подключение к базе данных.");
    } finally { setSaving(false); setSonarScanning(false); }
    return true;
  };

  const analyzeAll = async () => {
    if (analysisRunningRef.current) return;
    if (!selectedPractices.sast && !selectedPractices.sonar && !selectedPractices.secrets) {
      setNotice("Выберите хотя бы одну практику для запуска.");
      return;
    }
    if (!sonarSources.some((source) => source.code.trim())) { setNotice("Добавьте исходный код для проверки."); return; }
    if (!RELEASE_PATTERN.test(release)) { setNotice("Укажите релиз: 2–4 английские буквы, дефис и число от 1 до 9999. Например: test-456."); return; }
    if (commitHash.trim() && !COMMIT_HASH_PATTERN.test(commitHash.trim())) { setNotice("Укажите корректный хеш коммита."); return; }
    if (!archiveFiles.length && new Blob([code]).size > MAX_SOURCE_FILE_BYTES) { setNotice("Файл больше 100 МБ."); return; }
    analysisRunningRef.current = true;
    setAnalysisRunning(true); setScanProgress(0); setNotice("");
    const started = Date.now();
    const timer = window.setInterval(() => {
      const elapsed = Date.now() - started;
      setScanProgress(Math.min(95, Math.floor(95 * (1 - Math.exp(-elapsed / 6500)))));
    }, 100);
    let success = true;
    try {
      if (selectedPractices.sast && !await analyze()) success = false;
      if (selectedPractices.sonar && !await analyzeSonar()) success = false;
      if (selectedPractices.secrets) {
        setSecretsScanning(true);
        try { setSecretsResult(await runAnalysis<SecretScanResult>({ kind: "secrets", files: sonarSources })); }
        catch (error) { success = false; setNotice(error instanceof Error ? `Не удалось проверить секреты: ${error.message}` : "Не удалось проверить секреты."); }
        finally { setSecretsScanning(false); }
      }
    } catch (error) {
      success = false;
      setNotice(error instanceof Error ? `Ошибка проверки: ${error.message}` : "Не удалось выполнить проверку.");
    } finally {
      const remaining = MIN_SCAN_DISPLAY_MS - (Date.now() - started);
      if (remaining > 0) await new Promise((resolve) => window.setTimeout(resolve, remaining));
      window.clearInterval(timer);
      setScanProgress(success ? 100 : null);
      analysisRunningRef.current = false;
      setAnalysisRunning(false);
    }
  };

  const searchHistory = async () => {
    setHistoryLoading(true); setNotice("");
    try {
      const response = await fetch(`/api/scans?q=${encodeURIComponent(historyQuery.trim())}`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      setHistory(await response.json() as HistoricalScan[]);
    } catch (error) {
      console.error("Failed to load scan history", error);
      setNotice("Не удалось загрузить историю сканирований.");
    } finally { setHistoryLoading(false); }
  };

  const openHistoricalScan = async (id: string) => {
    setHistoryLoading(true); setNotice("");
    try {
      const response = await fetch(`/api/scans?id=${encodeURIComponent(id)}`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const stored = await response.json() as HistoricalScan & { findings: Finding[]; findingsTruncated?: boolean };
      setFilename(stored.projectName); setRelease(stored.release);
      setCommitHash(stored.commitHash ?? ""); setSonarResult(null);
      setResult({ language: stored.language, scannedLines: stored.scannedLines, durationMs: stored.durationMs,
        filesScanned: stored.filesScanned, summary: stored.summary, findings: stored.findings, findingsTruncated: stored.findingsTruncated,
        startedAt: stored.startedAt, commitHash: stored.commitHash, projectName: stored.projectName, release: stored.release });
      setFilter("all"); setFindingsPage(0); setExpanded(new Set());
      window.setTimeout(() => document.getElementById("findings")?.scrollIntoView({ behavior: "smooth" }), 50);
    } catch (error) {
      console.error("Failed to load historical scan", error);
      setNotice("Не удалось открыть результат сканирования.");
    } finally { setHistoryLoading(false); }
  };

  const clear = () => {
    if (analysisRunningRef.current) return;
    setScanProgress(null); setSecretsResult(null);
    setCommitHash("");
    setCode(""); setFilename(""); setFileSize(0); setResult(null); setSonarResult(null); setNotice(""); setArchiveFiles([]); setArchiveSkipped(0);
    if (inputRef.current) inputRef.current.value = "";
  };

  const loadDemo = () => {
    if (analysisRunningRef.current) return;
    setScanProgress(null); setSecretsResult(null);
    setCommitHash("");
    setCode(demoCode); setFilename("vulnerable-api.js"); setFileSize(new Blob([demoCode]).size);
    setLanguage("auto"); setResult(null); setSonarResult(null); setNotice(""); setArchiveFiles([]); setArchiveSkipped(0);
  };

  const exportReport = () => {
    if (!result) return;
    const report = buildScanJsonReport("CodeSentry Local SAST", appVersion, result);
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `${result.projectName.replace(/\.[^.]+$/, "")}-sast-report.json`;
    link.click(); URL.revokeObjectURL(link.href);
  };

  const exportSonarReport = () => {
    if (!sonarResult) return;
    const report = buildScanJsonReport("CodeSentry Sonar Lite", appVersion, sonarResult);
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `${sonarResult.projectName.replace(/\.[^.]+$/, "")}-sonar-report.json`;
    link.click(); URL.revokeObjectURL(link.href);
  };

  const exportSarif = () => {
    if (!result) return;
    const uniqueRules = [...new Map(result.findings.map((finding) => [finding.ruleId, finding])).values()];
    const report = {
      version: "2.1.0",
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      runs: [{
        invocations: result.startedAt ? [{ startTimeUtc: result.startedAt, executionSuccessful: true }] : undefined,
        properties: { release: result.release, startedAt: result.startedAt, commitHash: result.commitHash, findingsTruncated: result.findingsTruncated === true },
        tool: { driver: {
          name: "CodeSentry Local SAST",
          version: appVersion,
          informationUri: "https://github.com/shmatdmi/sast",
          properties: { release: result.release },
          rules: uniqueRules.map((finding) => ({
            id: finding.ruleId,
            name: finding.title,
            shortDescription: { text: finding.title },
            fullDescription: { text: finding.description },
            helpUri: finding.references[0],
            properties: { tags: [finding.cwe, finding.owasp, finding.category] },
          })),
        } },
        results: result.findings.map((finding) => ({
          ruleId: finding.ruleId,
          level: finding.severity === "critical" || finding.severity === "high" ? "error" : finding.severity === "medium" ? "warning" : "note",
          message: { text: finding.description + " " + finding.recommendation },
          locations: [{ physicalLocation: {
            artifactLocation: { uri: finding.filename || result.projectName },
            region: { startLine: finding.line, startColumn: finding.column, snippet: { text: finding.snippet } },
          } }],
          properties: { severity: finding.severity, confidence: finding.confidence, cwe: finding.cwe, category: finding.category },
        })),
      }],
    };
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/sarif+json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `${result.projectName.replace(/\.[^.]+$/, "")}.sarif`;
    link.click(); URL.revokeObjectURL(link.href);
  };

  const filteredFindings = useMemo(() => {
    if (!result) return [];
    return filter === "all" ? result.findings : result.findings.filter((finding) => finding.severity === filter);
  }, [filter, result]);
  return (
    <main className="app-shell" id="top">
      <aside className="sidebar" aria-label="Основная навигация">
        <a className="brand" href="#top"><span className="brand-mark"><ShieldIcon size={20} /></span><span>CODE<strong>SENTRY</strong></span></a>
        <nav>
          <div className="sidebar-heading">Проводник</div>
          <div className="sidebar-project">CODESENTRY <span>РАБОЧАЯ ОБЛАСТЬ</span></div>
          <a className={activeSection === "overview" ? "active" : ""} href="#overview" onClick={navigateToSection("overview")}><ScanIcon size={17} /><span>Обзор</span></a>
          <a className={activeSection === "scanner" ? "active" : ""} href="#scanner" onClick={navigateToSection("scanner")}><CodeIcon size={17} /><span>Сканер</span></a>
          <a className={activeSection === "sonar" ? "active" : ""} href="#sonar" onClick={navigateToSection("sonar")}><ShieldIcon size={17} /><span>Sonar Lite</span></a>
          <a className={activeSection === "history" ? "active" : ""} href="#history" onClick={navigateToSection("history")}><FileIcon size={17} /><span>История</span></a>
          <a className={activeSection === "findings" ? "active" : ""} href="#findings" onClick={navigateToSection("findings")}><AlertIcon size={17} /><span>Находки</span>{result && <b>{result.summary.total}</b>}</a>
          <a className={activeSection === "how" ? "active" : ""} href="#how" onClick={navigateToSection("how")}><FileIcon size={17} /><span>Справка</span></a>
          <a href="/instructions"><CodeIcon size={17} /><span>Инструкции</span></a>
          {user.role === "admin" && <a className={activeSection === "users" ? "active" : ""} href="#users" onClick={navigateToSection("users")}><UserIcon size={17} /><span>Пользователи</span></a>}
        </nav>
        <div className="sidebar-status"><span className="status-dot" /><div><strong>Движок активен</strong><small>Локальный режим</small></div></div>
        <div className="sidebar-version">v{appVersion}</div>
      </aside>
      <div className="app-main">
        <header className="topbar">
          <div className="breadcrumbs"><span>CodeSentry</span><i>/</i><strong>Мониторинг безопасности</strong></div>
          <div className="topbar-actions"><span className="privacy-badge"><LockIcon size={14} />Код не загружается в облако</span><span className="account-name"><UserIcon size={14} />{user.displayName}</span><button className="topbar-button" onClick={() => setPasswordOpen(true)}>Сменить пароль</button><button className="topbar-button" onClick={async () => { await fetch("/api/auth/logout", { method: "POST" }); window.location.reload(); }}>Выйти</button></div>
        </header>
        <div className="dashboard-content">
          <section className="overview" id="overview">
            <div className="page-heading"><div><span className="eyebrow">SECURITY CONTROL CENTER</span><h1>Обзор безопасности</h1><p>Запустите локальный SAST-анализ и получите карту рисков исходного кода.</p></div><button className="primary-cta" onClick={() => document.getElementById("scanner")?.scrollIntoView({ behavior: "smooth" })}><ScanIcon size={17} />Новый анализ</button></div>
            <div className="overview-grid">
              <article className="stat-panel accent"><div className="panel-label"><span>Статус защиты</span><span className="live-badge">LIVE</span></div><strong>{result ? (result.summary.score >= 85 ? "Стабильно" : result.summary.score >= 60 ? "Внимание" : "Высокий риск") : "Готов к работе"}</strong><div className="spark-bars" aria-hidden="true">{[34,48,40,65,58,76,69,82,78,91,86,96].map((height, index) => <i key={index} style={{ height: `${height}%` }} />)}</div><small>Анализ выполняется полностью на устройстве</small></article>
              <article className="stat-panel"><div className="panel-label"><span>Правила</span><ShieldIcon size={15} /></div><strong>{ruleCount}</strong><div className="stat-delta positive">● актуальная база</div><small>CWE и OWASP-категории</small></article>
              <article className="stat-panel"><div className="panel-label"><span>Охват</span><CodeIcon size={15} /></div><strong>{supportedLanguageCount}</strong><div className="stat-delta">языков и форматов</div><small>Исходники и ZIP-проекты</small></article>
              <article className="stat-panel"><div className="panel-label"><span>Последний скан</span><FileIcon size={15} /></div><strong>{result ? `${result.durationMs} мс` : "—"}</strong><div className="stat-delta">{result ? `${result.scannedLines.toLocaleString("ru-RU")} строк · ${languageLabels[result.language] ?? result.language}` : "ожидает запуска"}</div><small>{result ? filename || "code.txt" : "Нет истории отправки данных"}</small></article>
            </div>
          </section>
          <section className="history-panel" id="history">
            <div className="panel-header"><div><span className="panel-dot" /><div><h2>История сканирований</h2><p>Поиск по релизу или имени проекта</p></div></div></div>
            <div className="history-search"><input value={historyQuery} onChange={(event) => setHistoryQuery(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter") void searchHistory(); }} placeholder="test-456 или project.zip" aria-label="Поиск в истории" /><button onClick={() => void searchHistory()} disabled={historyLoading}>{historyLoading ? "Ищем…" : "Найти"}</button></div>
            {history.length > 0 && <div className="history-list">{history.map((scan) => <button key={scan.id} onClick={() => void openHistoricalScan(scan.id)}><strong>{scan.release}</strong><span>{scan.projectName}</span><span>{scan.scannedLines.toLocaleString("ru-RU")} строк · {scan.filesScanned} файлов · {scan.summary.total} находок · {scan.startedAt ? `Запуск: ${new Date(scan.startedAt).toLocaleString("ru-RU", { timeZoneName: "short" })}` : `Сохранён: ${new Date(scan.createdAt).toLocaleString("ru-RU")}`} · Коммит: <code title={scan.commitHash ?? undefined}>{scan.commitHash?.slice(0, 12) ?? "не указан"}</code></span></button>)}</div>}
          </section>
          <section className="workspace-shell" id="scanner" aria-label="Новый анализ">
            <div className="panel-header"><div><span className="panel-dot" /><div><h2>Новый анализ</h2><p>Источник, конфигурация и запуск практик</p></div></div><span className="panel-time">LOCAL / READY</span></div>
        <div className="input-grid">
          <div className={`drop-zone ${dragging ? "dragging" : ""} ${filename ? "has-file" : ""}`}
            onDragEnter={(event) => { event.preventDefault(); setDragging(true); }} onDragOver={(event) => event.preventDefault()}
            onDragLeave={(event) => { if (event.currentTarget === event.target) setDragging(false); }}
            onDrop={(event) => { event.preventDefault(); setDragging(false); const file = event.dataTransfer.files[0]; if (file) loadFile(file); }}>
            <input ref={inputRef} type="file" accept={[".zip", ...acceptedSourceExtensions.map((ext) => `.${ext}`)].join(",")} onChange={(event) => { const file = event.target.files?.[0]; if (file) void loadFile(file); }} />
            {filename ? <div className="selected-file"><span className="file-icon"><FileIcon size={26} /></span><div><strong>{filename}</strong><span>{archiveFiles.length ? `${archiveFiles.length} файлов с кодом${archiveSkipped ? ` · пропущено ${archiveSkipped}` : ""}` : `${formatBytes(fileSize)} · готов к анализу`}</span></div><button onClick={(event) => { event.stopPropagation(); clear(); }} aria-label="Удалить файл"><CloseIcon size={17} /></button></div>
              : <button className="drop-action" onClick={() => inputRef.current?.click()}><span className="upload-icon"><UploadIcon size={25} /></span><strong>Перетащите файл или ZIP сюда</strong><span>или <u>выберите на компьютере</u></span><small>файл до 100 МБ · ZIP-архив до 210 МБ<br />до 500 файлов, до 200 МБ кода после распаковки</small></button>}
          </div>
          <div className="code-panel">
            <div className="code-toolbar"><div><CodeIcon size={16} /><span>{archiveFiles.length ? `Предпросмотр: ${archiveFiles[0].name}` : filename || "Вставьте код вручную"}{preview.truncated ? " · показано начало файла" : ""}</span></div>{code && <button onClick={clear}>Очистить</button>}</div>
            <div className="editor-wrap"><div ref={lineNumbersRef} className="line-numbers" aria-hidden="true">{Array.from({ length: preview.lineCount }, (_, index) => <span key={index}>{index + 1}</span>)}</div><textarea value={preview.text} readOnly={analysisRunning || archiveFiles.length > 0 || preview.truncated} onScroll={(event) => { if (lineNumbersRef.current) lineNumbersRef.current.scrollTop = event.currentTarget.scrollTop; }} onChange={(event) => { setCode(event.target.value); setArchiveFiles([]); setArchiveSkipped(0); setResult(null); setSonarResult(null); setSecretsResult(null); setScanProgress(null); if (!filename) setFilename("code.txt"); }} wrap="off" spellCheck={false} aria-label="Исходный код" placeholder={"// Вставьте код для проверки\n// или загрузите файл слева"} /></div>
          </div>
        </div>
            <div className="practice-launch">
              <div className="practice-heading"><span className="panel-dot" /><div><h3>Запуск практик</h3><p>Укажите релиз и выберите проверки</p></div></div>
        {notice && <div className="notice" role="alert"><AlertIcon size={17} />{notice}</div>}
        <div className="action-bar">
          <label>Релиз<input className="release-input" value={release} onChange={(event) => setRelease(event.target.value)} placeholder="test-456" required pattern="[A-Za-z]{2,4}-[1-9][0-9]{0,3}" aria-describedby="release-hint" /></label>
          <small id="release-hint" className="release-hint">2–4 буквы A–Z, дефис, число 1–9999</small>
          <label>Хеш коммита<input className="release-input commit-input" value={commitHash} onChange={(event) => setCommitHash(event.target.value)} placeholder="Необязательно" maxLength={64} spellCheck={false} autoCapitalize="none" aria-describedby="commit-hint" /></label>
          <small id="commit-hint" className="release-hint">Хеш проверяемого коммита из git rev-parse HEAD</small>
          <fieldset className="practice-picker">
            <legend>Практики</legend>
            <label><input type="checkbox" checked={selectedPractices.sast} onChange={(event) => setSelectedPractices((current) => ({ ...current, sast: event.target.checked }))} />SAST</label>
            <label><input type="checkbox" checked={selectedPractices.sonar} onChange={(event) => setSelectedPractices((current) => ({ ...current, sonar: event.target.checked }))} />Sonar Lite</label>
            <label><input type="checkbox" checked={selectedPractices.secrets} onChange={(event) => setSelectedPractices((current) => ({ ...current, secrets: event.target.checked }))} />Поиск секретов</label>
          </fieldset>
          <button className="scan-all-button" onClick={() => void analyzeAll()} disabled={analysisRunning}><ShieldIcon size={17} />{saving ? "Сохраняем результат…" : scanning ? "Выполняется SAST…" : sonarScanning ? "Выполняется Sonar Lite…" : secretsScanning ? "Ищем секреты…" : analysisRunning ? "Завершаем проверку…" : "Запустить проверку"}</button>
          <label>Язык анализа<select value={language} disabled={archiveFiles.length > 0} onChange={(event) => setLanguage(event.target.value)}>{Object.entries(languageLabels).filter(([key]) => key !== "unknown" && key !== "multiple").map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
          <button className="demo-button" onClick={loadDemo}><CodeIcon size={16} />Загрузить пример</button>
        </div>
        {scanProgress !== null && <div className="scan-progress"><div className="scan-progress-label"><span>{analysisRunning ? "Проверка выполняется · приблизительный прогресс" : "Проверка завершена"}</span><strong>{scanProgress}%</strong></div><div className="scan-progress-track" role="progressbar" aria-label="Прогресс проверки" aria-valuemin={0} aria-valuemax={100} aria-valuenow={scanProgress}><div style={{ width: `${scanProgress}%` }} /></div></div>}
            </div>
          </section>

      <section className="results sast-panel" id="findings" ref={resultsRef} aria-live="polite">
        <div className="results-heading"><div><span className="panel-dot warning" /><div><h2>SAST</h2><p>{result ? `Результат анализа · ${result.release} · ${result.projectName}` : "Статический анализ безопасности исходного кода"}</p></div></div>{result && <div><button className="export-button" onClick={exportSarif}><DownloadIcon size={16} />SARIF</button><button className="export-button" onClick={exportReport}><DownloadIcon size={16} />JSON</button></div>}</div>
        {result ? <>
        <ScanDetails startedAt={result.startedAt} commitHash={result.commitHash} />
        {result.findingsTruncated && <div className="notice" role="status"><AlertIcon size={17} />Проверка завершена. В отчёт включена ограниченная выборка находок; сводка и оценка учитывают только её. В файле могут быть другие проблемы.</div>}
        <p title="Все физические строки проверенных файлов, включая пустые строки и комментарии. Пропущенные файлы архива не учитываются.">Проверено строк: <strong>{result.scannedLines.toLocaleString("ru-RU")}</strong> · Язык: <strong>{languageLabels[result.language] ?? result.language}</strong> · Файлов: <strong>{result.filesScanned ?? 1}</strong> · Включая пустые строки и комментарии</p>
        <div className="summary-grid">
          <div className="score-card"><ScoreRing score={result.summary.score} /><div><span>Оценка безопасности</span><strong>{result.summary.score >= 85 ? "Хороший результат" : result.summary.score >= 60 ? "Требует внимания" : "Высокий риск"}</strong><p>На основе серьёзности и количества найденных проблем</p></div></div>
          <div className="severity-card critical"><span>Критические</span><strong>{result.summary.critical}</strong><small>Исправить немедленно</small></div>
          <div className="severity-card high"><span>Высокие</span><strong>{result.summary.high}</strong><small>Высокий приоритет</small></div>
          <div className="severity-card medium"><span>Средние</span><strong>{result.summary.medium}</strong><small>Запланировать исправление</small></div>
        </div>
        <div className="findings-panel">
          <div className="findings-toolbar"><div><h3>Найденные проблемы <span>{result.summary.total}</span></h3><p>Анализ завершён за {result.durationMs} мс</p></div><div className="filters" role="group" aria-label="Фильтр по серьёзности">{severities.map((severity) => {
            const count = severity === "all" ? result.summary.total : result.summary[severity];
            return <button key={severity} onClick={() => { setFilter(severity); setFindingsPage(0); }} className={filter === severity ? "active" : ""}>{severityLabels[severity]} <span>{count}</span></button>;
          })}</div></div>
          {filteredFindings.length ? <><div className="finding-list">{filteredFindings.slice(findingsPage * FINDINGS_PER_PAGE, (findingsPage + 1) * FINDINGS_PER_PAGE).map((finding) => <FindingCard key={finding.id} finding={finding} expanded={expanded.has(finding.id)} onToggle={() => setExpanded((current) => { const next = new Set(current); if (next.has(finding.id)) next.delete(finding.id); else next.add(finding.id); return next; })} />)}</div>{filteredFindings.length > FINDINGS_PER_PAGE && <div className="filters" aria-label="Страницы находок"><button onClick={() => setFindingsPage((page) => page - 1)} disabled={findingsPage === 0}>Назад</button><span>Страница {findingsPage + 1} из {Math.ceil(filteredFindings.length / FINDINGS_PER_PAGE)}</span><button onClick={() => setFindingsPage((page) => page + 1)} disabled={(findingsPage + 1) * FINDINGS_PER_PAGE >= filteredFindings.length}>Вперёд</button></div>}</>
            : <div className="empty-findings"><span><CheckIcon size={28} /></span><h3>Проблем этой категории нет</h3><p>Попробуйте выбрать другой фильтр.</p></div>}
        </div>
        <div className="disclaimer"><AlertIcon size={16} /><p><strong>Важно:</strong> автоматический SAST-анализ не заменяет ручной аудит безопасности. Проверяйте контекст находок и дополняйте анализ dependency scanning, DAST и code review.</p></div>
        </> : <div className="sast-empty"><ShieldIcon size={30} /><h3>{code.trim() ? "Код готов к SAST-проверке" : "Сначала добавьте исходный код"}</h3><p>Выберите практику SAST в панели запуска — здесь появятся оценка безопасности, найденные уязвимости и рекомендации.</p></div>}
      </section>

          <SonarLite sources={sonarSources} result={sonarResult} onExport={exportSonarReport} />

          <section className="how" id="secrets">
            <div className="section-kicker">ПОИСК СЕКРЕТОВ</div><h2>Секреты в исходном коде</h2>
            <p>Проверка выполняется локально по известным шаблонам. Действительность найденных данных не проверяется; возможны ложные срабатывания.</p>
            {secretsResult ? <><p>Проверено файлов: {secretsResult.filesScanned}. Находок: {secretsResult.findings.length}{secretsResult.truncated ? " (показана часть результатов)" : ""}.</p>
              <div className="finding-list">{secretsResult.findings.map((finding, index) => <article className="finding-card" key={`${finding.filename}-${finding.line}-${finding.ruleId}-${index}`}><div className="finding-details"><strong>{finding.title}</strong><p><code>{finding.ruleId}</code> · {finding.filename}:{finding.line}:{finding.column}</p><p>{finding.recommendation}</p></div></article>)}</div>
            </> : <p>Выберите «Поиск секретов» и запустите проверку.</p>}
          </section>

          <section className="how" id="how"><div className="section-kicker">РАБОЧИЙ ПРОЦЕСС</div><h2>От исходника до исправления</h2><div className="how-grid"><article><span>01</span><FileIcon size={22} /><h3>Добавьте источник</h3><p>Файл, ZIP-проект или фрагмент кода остаётся внутри браузера.</p></article><article><span>02</span><ScanIcon size={22} /><h3>Запустите движок</h3><p>Правила безопасной разработки проверят каждую строку локально.</p></article><article><span>03</span><ShieldIcon size={22} /><h3>Устраните риски</h3><p>Используйте CWE, точную строку и рекомендацию для каждой находки.</p></article></div><p className="instructions-entry">Работаете из терминала или подключаете AI-ассистента? <a href="/instructions">Открыть инструкции по API и MCP →</a></p></section>
          {user.role === "admin" && <UsersPanel currentUserId={user.id} />}
          <footer><p>CodeSentry Local SAST · v{appVersion}</p><span>Система работает штатно</span><span className="footer-status"><i />LOCAL</span></footer>
        </div>
      </div>
      {passwordOpen && <PasswordDialog forced={user.mustChangePassword} onClose={() => setPasswordOpen(false)} />}
    </main>
  );
}
