import type { fields as En } from "../en/fields";
import type { Translation } from "../types";

export const fields = {
  "fields.setByServer": "(vom Server festgelegt)",
  "fields.custom": "Eigene Dauer…",
  "fields.customAmount": "Eigene Dauer: Anzahl",
  "fields.customUnit": "Eigene Dauer: Einheit",
  "fields.cappedAt": "Höchstens {duration}",
  "fields.atLeast": "Mindestens {duration}",
  "fields.equals": "= {duration}",
  "fields.hide": "Verbergen",
  "fields.show": "Zeigen",
  "fields.whatToShare": "Was möchten Sie teilen?",
  "fields.tabText": "Text",
  "fields.tabFile": "Datei",
  "fields.secret": "Geheimnis",
  "fields.secretPlaceholder": "Passwort, API-Schlüssel oder private Notiz einfügen",
  "fields.textTooLong": "Dieser Text ist {size} groß. Erlaubt sind {max}; teilen Sie ihn stattdessen als Datei.",
  "fields.signInForMore": "Melden Sie sich an, um bis zu {max} Text zu teilen.",
  "fields.remove": "Entfernen",
  "fields.dropTitle": "Datei hier ablegen oder auswählen",
  "fields.dropHint": "Bis zu {max}. Sie wird verschlüsselt, bevor sie dieses Gerät verlässt.",
  "fields.fileTooLarge": "{name} ist {size} groß. Dateien dürfen höchstens {max} groß sein.",
  "fields.note": "Notiz",
  "fields.noteOptional": "optional, ebenfalls verschlüsselt",
} as const satisfies Translation<typeof En>;
