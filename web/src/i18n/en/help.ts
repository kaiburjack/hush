/** Help page (/help, DESIGN §4.10). */
export const help = {
  "help.title": "How {app} works",
  "help.lede": "A short, honest guide to what happens to a secret you share and who can read it.",
  "help.e2eTitle": "Encrypted before it leaves your device",
  "help.e2eBody":
    "When you create a link, your browser encrypts the text or file with a fresh random key. Only the encrypted data is uploaded. The key is put in the part of the link after {hash}, which browsers never send to a server. Whoever has the full link can decrypt the secret; the server can't.",
  "help.e2eSees":
    "The server does see some facts: roughly how large the secret is, when it was created and opened, its expiry, the IP addresses that talk to it, and (if you're signed in) your account.",
  "help.viewsTitle": "One-time and multi-view links",
  "help.viewsBody":
    "A one-time link is deleted from the server the moment someone opens it, so if your recipient gets \"not available\", someone else may have opened it first. A multi-view link works until it expires{max}. Expired secrets are deleted for good.",
  "help.viewsMax": " (at most {duration} on this server)",
  "help.passwordTitle": "Passwords and separate keys",
  "help.passwordBody":
    "You can add a password, or get the link and key as two separate pieces. Send the second piece through a different channel (for example, the link by email and the password by phone), so intercepting one channel isn't enough.",
  "help.filesTitle": "Files",
  "help.filesBody": "Files are encrypted in chunks in your browser, up to {size}.",
  "help.moreTitle": "Receipts, requests and recipients",
  "help.receiptsTerm": "Read receipts",
  "help.receiptsBody":
    "{term} give you a private tracking link that shows whether the secret was opened, and lets you delete it early. They're kept under {link} in this browser.",
  "help.receiptsLink": "Receipts",
  "help.requestsTerm": "Requests",
  "help.requestsBody":
    "{term} work the other way round: you send someone a link, they type the secret, and it's encrypted for a key that only your browser holds. Export that key if you want to read the reply elsewhere.",
  "help.recipientsTerm": "Restricted recipients",
  "help.recipientsBody":
    "{term} means only a named person can open the link, after signing in{codes}. A leaked link is then useless to anyone else.",
  "help.recipientsCodes": " or proving their address with an emailed code",
  "help.limitsTitle": "What this can't protect against",
  "help.limitCode":
    "The encryption runs in code this server sends to your browser. If the server were compromised, it could send modified code. Self-hosting by someone you trust is what makes this safe.",
  "help.limitSize": "The size of a secret is visible, so a 4-character password and a long key look different.",
  "help.limitLink": "Anyone who gets the complete link (and password, if any) before your recipient can open it.",
  "help.limitDevice": "A compromised device on either end can read the secret once it's decrypted.",
} as const;
