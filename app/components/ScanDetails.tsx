import type { ScanMetadata } from "../lib/scan-metadata";

export default function ScanDetails({ startedAt, commitHash }: ScanMetadata) {
  return <dl className="scan-details">
    <div><dt>Время запуска</dt><dd>{startedAt
      ? <time dateTime={startedAt}>{new Date(startedAt).toLocaleString("ru-RU", { timeZoneName: "short" })}</time>
      : "Неизвестно"}</dd></div>
    <div><dt>Хеш коммита</dt><dd>{commitHash ? <code>{commitHash}</code> : "Не указан"}</dd></div>
  </dl>;
}
