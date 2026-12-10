import { Injectable, Logger } from '@nestjs/common'

export interface Mail { to: string; subject: string; text: string }
export interface MailTransport { send(m: Mail): Promise<void> }

/**
 * Outgoing mail. With SMTP_URL set, mail goes through nodemailer (SMTP). Without it (development/tests) messages are only kept in an
 * in-memory outbox and logged WITHOUT the secret link, so tokens never reach log files. Production requires SMTP_URL (see
 * productionConfigProblems). SMTP delivery itself has NOT been exercised against a real mail server in this repository's tests.
 */
@Injectable()
export class Mailer implements MailTransport {
  private log = new Logger('Mailer')
  readonly outbox: Mail[] = []
  private smtp: any
  async send(m: Mail) {
    if (process.env.SMTP_URL) {
      if (!this.smtp) { const nm: any = await import('nodemailer'); this.smtp = (nm.default ?? nm).createTransport(process.env.SMTP_URL) }
      await this.smtp.sendMail({ from: process.env.MAIL_FROM || 'EncryptUs <no-reply@localhost>', to: m.to, subject: m.subject, text: m.text })
      return
    }
    this.outbox.push(m); if (this.outbox.length > 100) this.outbox.shift()
    this.log.log(`[dev outbox] mail to ${m.to.replace(/(.).+(@.+)/, '$1***$2')}: "${m.subject}" (body not logged)`)
  }
}
