"use client";
import { useState } from "react";

export default function PasswordDialog({ forced, onClose }: { forced: boolean; onClose: () => void }) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [success, setSuccess] = useState(false);
  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy) return;
    setError("");
    if (newPassword !== confirm) return setError("Новые пароли не совпадают");
    setBusy(true);
    try {
      const response = await fetch("/api/auth/password", { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify({ currentPassword, newPassword }) });
      if (!response.ok) {
        const body = await response.json() as { error?: string };
        setError(body.error ?? "Не удалось сменить пароль");
        return;
      }
      setCurrentPassword(""); setNewPassword(""); setConfirm("");
      setSuccess(true);
    } catch {
      setError("Не удалось сменить пароль. Проверьте соединение и попробуйте снова.");
    } finally {
      setBusy(false);
    }
  };
  if (success) return <div className="dialog-backdrop"><div className="password-dialog"><h2 role="status">Пароль успешно изменён</h2><p>Войдите с новым паролем, чтобы продолжить работу.</p><div><button type="button" onClick={() => window.location.reload()}>Войти снова</button></div></div></div>;
  return <div className="dialog-backdrop"><form className="password-dialog" onSubmit={submit}><h2>{forced ? "Необходимо сменить пароль" : "Смена пароля"}</h2><p>{forced ? "Администратор выдал временный пароль. Задайте пароль для продолжения работы." : "После смены пароля потребуется войти заново."}</p><label>Текущий пароль<input type="password" autoComplete="current-password" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} required /></label><label>Новый пароль<input type="password" autoComplete="new-password" minLength={7} maxLength={256} value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required /></label><label>Повторите новый пароль<input type="password" autoComplete="new-password" minLength={7} maxLength={256} value={confirm} onChange={(e) => setConfirm(e.target.value)} required /></label>{error && <div className="login-error" role="alert">{error}</div>}<div><button type="submit" disabled={busy}>{busy ? "Сохранение…" : "Сменить пароль"}</button>{!forced && <button type="button" className="secondary" disabled={busy} onClick={onClose}>Отмена</button>}</div></form></div>;
}
