import type { validation as En } from "../en/validation";
import type { Translation } from "../types";

export const validation = {
  "validation.unexpectedResponse": "Der Server hat eine Antwort gesendet, die diese Seite nicht versteht. Laden Sie die Seite neu. Wenn das wieder passiert, ist der Server möglicherweise falsch eingerichtet oder veraltet.",
  "validation.badDownloadUrl": "Der Server hat für den Download auf ein unerwartetes Ziel verwiesen. Der Download wurde daher nicht gestartet.",
  "validation.sizeMismatch": "Die Datei auf dem Server hat nicht die Größe, die in den Angaben des Absenders steht. Sie wurde möglicherweise verändert und daher nicht heruntergeladen.",
  "validation.downloadIncomplete": "Der Download war unvollständig oder wurde unterwegs verändert.",
} as const satisfies Translation<typeof En>;
