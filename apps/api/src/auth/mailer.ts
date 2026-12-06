import nodemailer from "nodemailer";
import type { Env } from "@sentinel/config";

export interface Mailer { send(to: string, subject: string, text: string): Promise<void> }

export function smtpMailer(env: Env): Mailer {
  const t = nodemailer.createTransport({ host: env.SMTP_HOST, port: env.SMTP_PORT, secure: false, ignoreTLS: true });
  return { async send(to, subject, text) { await t.sendMail({ from: env.MAIL_FROM, to, subject, text }); } };
}
