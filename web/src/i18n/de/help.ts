import type { help as En } from "../en/help";
import type { Translation } from "../types";

export const help = {
  "help.title": "So funktioniert {app}",
  "help.lede": "Eine kurze, ehrliche Erklärung, was mit einem geteilten Geheimnis passiert und wer es lesen kann.",
  "help.e2eTitle": "Verschlüsselt, bevor es Ihr Gerät verlässt",
  "help.e2eBody":
    "Wenn Sie einen Link erstellen, verschlüsselt Ihr Browser den Text oder die Datei mit einem neuen, zufälligen Schlüssel. Hochgeladen werden nur die verschlüsselten Daten. Der Schlüssel steht im Teil des Links nach {hash}, den Browser nie an einen Server senden. Wer den vollständigen Link hat, kann das Geheimnis entschlüsseln – der Server kann es nicht.",
  "help.e2eSees":
    "Einiges sieht der Server trotzdem: ungefähr wie groß das Geheimnis ist, wann es erstellt und geöffnet wurde, seinen Ablauf, die IP-Adressen, die darauf zugreifen, und (wenn Sie angemeldet sind) Ihr Konto.",
  "help.viewsTitle": "Einmal-Geheimnisse und mehrfach abrufbare Links",
  "help.viewsBody":
    "Ein Einmal-Link wird vom Server gelöscht, sobald jemand ihn öffnet. Sieht Ihr Empfänger „nicht verfügbar“, hat es womöglich schon jemand anderes geöffnet. Ein mehrfach abrufbarer Link funktioniert bis zu seinem Ablauf{max}. Abgelaufene Geheimnisse werden endgültig gelöscht.",
  "help.viewsMax": " (auf diesem Server höchstens {duration})",
  "help.passwordTitle": "Passwörter und getrennte Schlüssel",
  "help.passwordBody":
    "Sie können ein Passwort hinzufügen oder Link und Schlüssel als zwei getrennte Teile erhalten. Schicken Sie den zweiten Teil über einen anderen Kanal (zum Beispiel den Link per E-Mail und das Passwort per Telefon), damit das Abfangen eines Kanals nicht ausreicht.",
  "help.filesTitle": "Dateien",
  "help.filesBody": "Dateien werden in Ihrem Browser stückweise verschlüsselt, bis zu {size}.",
  "help.moreTitle": "Lesebestätigungen, Anfragen und Empfänger",
  "help.receiptsTerm": "Lesebestätigungen",
  "help.receiptsBody":
    "{term} geben Ihnen einen privaten Tracking-Link, der zeigt, ob das Geheimnis geöffnet wurde, und mit dem Sie es vorzeitig löschen können. Sie finden sie in diesem Browser unter {link}.",
  "help.receiptsLink": "Bestätigungen",
  "help.requestsTerm": "Anfragen",
  "help.requestsBody":
    "{term} funktionieren umgekehrt: Sie schicken jemandem einen Link, die Person gibt das Geheimnis ein, und es wird für einen Schlüssel verschlüsselt, den nur Ihr Browser besitzt. Exportieren Sie diesen Schlüssel, wenn Sie die Antwort woanders lesen möchten.",
  "help.recipientsTerm": "Festgelegte Empfänger",
  "help.recipientsBody":
    "{term} bedeutet: Nur eine bestimmte Person kann den Link öffnen, nachdem sie sich angemeldet{codes} hat. Ein weitergegebener Link nützt dann niemand anderem.",
  "help.recipientsCodes": " oder ihre Adresse mit einem per E-Mail gesendeten Code bestätigt",
  "help.limitsTitle": "Wovor das nicht schützen kann",
  "help.limitCode":
    "Die Verschlüsselung läuft in Code, den dieser Server an Ihren Browser schickt. Wäre der Server kompromittiert, könnte er veränderten Code ausliefern. Sicher ist das nur, wenn jemand den Server betreibt, dem Sie vertrauen.",
  "help.limitSize": "Die Größe eines Geheimnisses ist sichtbar: Ein Passwort mit vier Zeichen sieht anders aus als ein langer Schlüssel.",
  "help.limitLink": "Wer den vollständigen Link (und gegebenenfalls das Passwort) vor Ihrem Empfänger bekommt, kann das Geheimnis öffnen.",
  "help.limitDevice": "Ein kompromittiertes Gerät auf einer der beiden Seiten kann das Geheimnis lesen, sobald es entschlüsselt ist.",
} as const satisfies Translation<typeof En>;
