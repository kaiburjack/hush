/** Defensive checks on server answers and downloaded files (W5). */
export const validation = {
  "validation.unexpectedResponse": "The server sent an answer this page doesn't understand. Reload the page; if it keeps happening, the server may be misconfigured or out of date.",
  "validation.badDownloadUrl": "The server pointed the download somewhere unexpected, so it wasn't started.",
  "validation.sizeMismatch": "The server's file doesn't have the size the sender's metadata says, so it may have been modified. It wasn't downloaded.",
  "validation.downloadIncomplete": "The download was incomplete or was modified on the way.",
} as const;
