import { useEffect, useId, useState, type FormEvent } from "react";
import { Link } from "../lib/router";
import { api } from "../api";
import { ExpiryField, Toggle } from "../components/fields";
import { ExportPanel, RequestImport } from "../components/requests";
import {
  CopyField,
  ErrorNotice,
  ErrorSlot,
  Notice,
  PageHeader,
  ReadOnlyNotice,
  RowConfirm,
  SignInPrompt,
  StableLabel,
  useConfirmSwap,
  NeedsCrypto,
} from "../components/ui";
import { useConfig } from "../config";
import type { MsgKey } from "../i18n/core";
import { DELETE_OVERRIDES, describeError, longestErrorMessage } from "../i18n/errors";
import { useI18n } from "../i18n/react";
import { b64uDecode, b64uEncode } from "../crypto/encoding";
import {
  deriveReplyToken,
  deriveReplyVerifier,
  encodeRespondFragment,
  generateRequestKeyPair,
  publicKeyFingerprint,
  sealRequestTexts,
} from "../crypto/request";
import { formatDateTime, formatRelative } from "../lib/format";
import { checkStatus, phaseOf, setStatus, useLocalRequests, type RequestPhase } from "../lib/requestStatus";
import {
  codePoints,
  forgetRequest,
  hasControlChars,
  loadRequest,
  replaceRequestKeys,
  saveRequest,
  updateRequest,
  type StoredRequest,
} from "../lib/requestStore";
import { toTopBeforeSwap } from "../lib/scroll";
import { useHoldReload } from "../lib/buildWatch";
import { linkBase } from "../lib/secrets";

/** Label limit in code points when the server doesn't say (features.maxLabelLength). */
export const DEFAULT_MAX_LABEL = 100;

interface Created {
  rec: StoredRequest;
  link: string;
  /** The browser refused to store the key: the user must export it before getting the link. */
  storageFailed: boolean;
}

/** Responder link for a stored request: `/r/{id}#{fp}.{labelKey}`. */
export async function respondLink(rec: Pick<StoredRequest, "id" | "publicKey" | "labelKey">, base: string): Promise<string> {
  const fp = await publicKeyFingerprint(b64uDecode(rec.publicKey));
  const fragment = encodeRespondFragment(fp, b64uDecode(rec.labelKey));
  return `${base}/r/${encodeURIComponent(rec.id)}#${fragment}`;
}

/** Seals the label and note with a fresh label key, each bound to its field (sealRequestTexts, §1.4). */
export const sealRequestText = (label: string, note: string) => sealRequestTexts(label, note);

/** Encrypts or decrypts: nothing happens on a page without WebCrypto (H4). */
export function RequestCreatePage() {
  return (
    <NeedsCrypto>
      <RequestCreatePageBody />
    </NeedsCrypto>
  );
}

function RequestCreatePageBody() {
  const cfg = useConfig();
  const { t, lang } = useI18n();
  const labelId = useId();
  const noteId = useId();
  const maxNote = cfg.features.maxNoteLength ?? 0;
  const maxLabel =
    typeof cfg.features.maxLabelLength === "number" && cfg.features.maxLabelLength > 0 ? cfg.features.maxLabelLength : DEFAULT_MAX_LABEL;
  const presets = cfg.limits.expiries.filter((s) => s <= cfg.limits.maxExpiry);
  const [label, setLabel] = useState("");
  const [note, setNote] = useState("");
  const [notify, setNotify] = useState(false);
  const [expiresIn, setExpiresIn] = useState(() => presets[presets.length - 1] ?? cfg.limits.defaultExpiry);
  const [responseExpiresIn, setResponseExpiresIn] = useState(cfg.limits.defaultExpiry);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [created, setCreated] = useState<Created | null>(null);
  // Typed input, key generation and the request being created, or keys this browser couldn't store
  // (they exist only on this page).
  useHoldReload(busy || (created ? created.storageFailed : label !== "" || note !== ""));

  if (cfg.features.readOnly || !cfg.features.requests) {
    return (
      <div className="page">
        <PageHeader title={t("request.title")} />
        {cfg.features.readOnly ? <ReadOnlyNotice /> : <p>{t("request.disabled")}</p>}
      </div>
    );
  }
  if (cfg.auth.enabled && cfg.auth.requireForCreate && !cfg.user) {
    return (
      <div className="page">
        <PageHeader title={t("request.title")}>{t("request.ledeSignIn")}</PageHeader>
        <SignInPrompt what="request" />
        <LocalRequests />
      </div>
    );
  }

  const canNotify = !!cfg.features.notifications && !!cfg.user?.emailVerified;
  // The server counts code points of the trimmed plaintext (W5.4).
  const noteLength = codePoints(note.trim());
  const noteTooLong = noteLength > maxNote;
  const noteBadChars = hasControlChars(note);
  const labelBadChars = hasControlChars(label);
  // Code points, like the server (never the textarea's UTF-16 maxLength).
  const labelLength = codePoints(label.trim());
  const labelTooLong = labelLength > maxLabel;
  const invalid = noteTooLong || noteBadChars || labelBadChars || labelTooLong;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy || invalid) return;
    setBusy(true);
    setError(null);
    try {
      const text = label.trim();
      const noteText = maxNote > 0 ? note.trim() : "";
      const kp = await generateRequestKeyPair();
      const sealed = await sealRequestText(text, noteText);
      const res = await api.createRequest({
        publicKey: b64uEncode(kp.publicKey),
        // Only the verifier: the reply token comes from the label key, which only the link carries.
        replyVerifier: await deriveReplyVerifier(sealed.labelKey),
        label: sealed.label,
        ...(sealed.note ? { note: sealed.note } : {}),
        ...(canNotify && notify ? { notify: true } : {}),
        expiresIn,
        responseExpiresIn,
      });
      const rec: StoredRequest = {
        v: 2,
        id: res.id,
        privateKey: b64uEncode(kp.ecPrivateKeyPkcs8),
        pqSeed: b64uEncode(kp.pqSeed),
        publicKey: b64uEncode(kp.publicKey),
        manageToken: res.manageToken,
        labelKey: b64uEncode(sealed.labelKey),
        label: text,
        ...(noteText ? { note: noteText } : {}),
        createdAt: new Date().toISOString(),
        expiresAt: res.expiresAt,
      };
      const stored = saveRequest(rec);
      setStatus(rec.id, "open");
      const link = await respondLink(rec, linkBase(cfg.linksUrl));
      // The result can arrive long after the click: swap it in at the top, shifting nothing.
      await toTopBeforeSwap();
      setCreated({ rec, link, storageFailed: !stored });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  if (created) {
    return (
      <CreatedView
        created={created}
        onAgain={() => {
          setCreated(null);
          setLabel("");
          setNote("");
        }}
      />
    );
  }

  return (
    <div className="page">
      <PageHeader title={t("request.title")}>{t("request.lede")}</PageHeader>
      <form className="compose" onSubmit={submit}>
        <div className="field">
          <label htmlFor={labelId} className="field-label">
            {t("request.labelLabel")}
          </label>
          <textarea
            id={labelId}
            rows={3}
            placeholder={t("request.labelPlaceholder")}
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            aria-invalid={labelBadChars || labelTooLong}
            aria-describedby={`${labelId}-hint`}
          />
          <p
            id={`${labelId}-hint`}
            className={`field-hint${labelBadChars || labelTooLong ? " is-error" : ""}`}
            role={labelBadChars || labelTooLong ? "alert" : undefined}
          >
            {labelBadChars ? t("request.labelControlChars") : labelTooLong ? t("request.labelTooLong", { max: maxLabel }) : t("request.labelHint")}{" "}
            <span className="tabular">{t("request.labelCount", { count: labelLength, max: maxLabel })}</span>
          </p>
        </div>
        {maxNote > 0 && (
          <div className="field">
            <label htmlFor={noteId} className="field-label">
              {t("request.noteLabel")} <span className="optional">{t("request.noteOptional")}</span>
            </label>
            <textarea
              id={noteId}
              rows={2}
              placeholder={t("request.notePlaceholder")}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              aria-invalid={noteTooLong || noteBadChars}
              aria-describedby={`${noteId}-count`}
            />
            <p
              className={`field-hint tabular${noteTooLong || noteBadChars ? " is-error" : ""}`}
              id={`${noteId}-count`}
              role={noteBadChars ? "alert" : undefined}
            >
              {noteBadChars
                ? t("request.noteControlChars")
                : noteTooLong
                  ? `${t("request.noteCount", { count: noteLength, max: maxNote })} · ${t("request.noteTooLong", { max: maxNote })}`
                  : t("request.noteCount", { count: noteLength, max: maxNote })}
            </p>
          </div>
        )}
        <fieldset className="options" disabled={busy}>
          <legend className="visually-hidden">{t("request.settings")}</legend>
          <ExpiryField label={t("request.linkWorksFor")} value={expiresIn} onChange={setExpiresIn} />
          <ExpiryField label={t("request.keepReplyFor")} value={responseExpiresIn} onChange={setResponseExpiresIn} />
          {canNotify && (
            <Toggle
              label={t("request.notify")}
              hint={t("request.notifyHint", { email: cfg.user?.email ?? "" })}
              checked={notify}
              onChange={setNotify}
            />
          )}
        </fieldset>
        <div className="form-actions">
          <button type="submit" className="btn btn-primary btn-large" disabled={busy || label.trim() === "" || invalid}>
            <StableLabel current={busy ? t("request.creating") : t("request.create")} variants={[t("request.create"), t("request.creating")]} />
          </button>
        </div>
        {/* After the button, in space held from the click on: an error arriving later moves nothing
            (not the list below). Resubmitting is the retry. */}
        <ErrorSlot
          active={busy || error != null}
          longest={longestErrorMessage(lang, [t("request.outcomeUnknown")])}
          signIn={cfg.auth.enabled ? "request" : undefined}
        >
          {error != null && <ErrorNotice error={error} what="request" overrides={{ outcome_unknown: "request.outcomeUnknown" }} />}
        </ErrorSlot>
      </form>
      <LocalRequests />
    </div>
  );
}

function CreatedView({ created, onAgain }: { created: Created; onAgain: () => void }) {
  const { t } = useI18n();
  const [showExport, setShowExport] = useState(created.storageFailed);
  const [exported, setExported] = useState(!created.storageFailed);
  const [cancelled, setCancelled] = useState(false);
  const { rec, link } = created;
  const inboxPath = `/inbox/${encodeURIComponent(rec.id)}`;

  if (cancelled) {
    return (
      <div className="page">
        <PageHeader key="cancelled" title={t("request.cancelledTitle")} focus>{t("request.cancelledBody")}</PageHeader>
        <div className="form-actions">
          <button type="button" className="btn" onClick={onAgain}>
            {t("request.makeAnother")}
          </button>
        </div>
      </div>
    );
  }

  if (!exported) {
    return (
      <div className="page">
        <PageHeader key="save-key" title={t("request.saveKeyTitle")} focus>{t("request.saveKeyBody")}</PageHeader>
        <Notice tone="warn" title={t("request.exportFirstTitle")}>
          {t("request.exportFirstBody")}
        </Notice>
        <ExportPanel rec={rec} />
        <div className="form-actions">
          <button type="button" className="btn btn-primary" onClick={() => setExported(true)}>
            {t("request.savedShowLink")}
          </button>
          <button
            type="button"
            className="btn btn-quiet"
            onClick={async () => {
              await api.cancelRequest(rec.id, rec.manageToken).catch(() => undefined);
              forgetRequest(rec.id);
              setCancelled(true);
            }}
          >
            {t("request.cancelRequest")}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="page">
      <PageHeader key="ready" title={t("request.readyTitle")} focus>{t("request.readyBody")}</PageHeader>
      <section className="slip">
        <CopyField
          label={t("request.linkToSend")}
          value={link}
          copyLabel={t("request.copyLink")}
          hint={t("request.linkHint", { date: formatDateTime(rec.expiresAt) })}
        />
      </section>
      <Notice tone="info" title={t("request.keyStaysTitle")}>
        {created.storageFailed ? t("request.keyNotStored") : t("request.keyStored")}
      </Notice>
      <div className="form-actions">
        {!created.storageFailed && (
          <Link className="btn btn-primary" to={inboxPath}>
            {t("request.openInbox")}
          </Link>
        )}
        <button type="button" className="btn" aria-expanded={showExport} onClick={() => setShowExport((v) => !v)}>
          {t("request.exportKey")}
        </button>
        <button type="button" className="btn btn-quiet" onClick={onAgain}>
          {t("request.makeAnother")}
        </button>
      </div>
      {showExport && <ExportPanel rec={rec} />}
    </div>
  );
}

const PHASE_LABEL: Record<RequestPhase, MsgKey> = {
  awaiting: "request.phaseAwaiting",
  uploading: "request.phaseUploading",
  provided: "request.phaseProvided",
  collected: "request.phaseCollected",
  expired: "request.phaseExpired",
  revoked: "request.phaseRevoked",
  gone: "request.phaseGone",
};

/** Status pill; reserves the width of the longest status in the current language. */
export function RequestPhasePill({ phase }: { phase: RequestPhase | null }) {
  const { t } = useI18n();
  const label = (p: RequestPhase) => t(PHASE_LABEL[p] as "request.phaseAwaiting");
  const all = (Object.keys(PHASE_LABEL) as RequestPhase[]).map(label);
  return (
    <span className={`pill pill-req-${phase ?? "checking"}`}>
      <StableLabel current={phase ? label(phase) : t("request.checking")} variants={[t("request.checking"), ...all]} />
    </span>
  );
}

function LocalRequests() {
  const cfg = useConfig();
  const { t } = useI18n();
  const { recs, status } = useLocalRequests();
  /** Kept as a function so the message follows a language switch. */
  const [message, setMessage] = useState<{ tone: "success" | "error"; text: () => string } | null>(null);
  const purge = useConfirmSwap();
  const [purging, setPurging] = useState(false);
  const collected = recs.filter((r) => phaseOf(r, status(r.id)) === "collected");

  const purgeAll = async () => {
    setPurging(true);
    let failed = 0;
    for (const r of recs) {
      const phase = phaseOf(r, status(r.id));
      if (phase === "awaiting" || phase === "uploading" || phase === "provided" || phase === null) {
        try {
          await api.cancelRequest(r.id, r.manageToken);
        } catch {
          // Keep its key: the link may still work, and the user can retry.
          failed++;
          continue;
        }
      }
      forgetRequest(r.id);
    }
    setPurging(false);
    purge.close();
    setMessage(
      failed
        ? { tone: "error", text: () => t("request.purgeFailed", { count: failed }) }
        : { tone: "success", text: () => t("request.purgeDone") },
    );
  };

  return (
    <section className="list-section" aria-labelledby="local-requests-h">
      <div className="section-head">
        <h2 id="local-requests-h">{t("request.listTitle")}</h2>
        {recs.length > 0 && (
          <div className="section-actions">
            <button
              type="button"
              className="btn btn-small btn-quiet"
              disabled={collected.length === 0}
              onClick={() => {
                const count = collected.length;
                collected.forEach((r) => forgetRequest(r.id));
                setMessage({ tone: "success", text: () => t("request.clearedCollected", { count }) });
              }}
            >
              {t("request.clearCollected")}
            </button>
            {purge.confirming ? (
              <span className="row-confirm" role="group" aria-label={t("request.confirmPurge")}>
                <button ref={purge.confirmRef} type="button" className="btn btn-small btn-danger" disabled={purging} onClick={purgeAll}>
                  <StableLabel
                    current={purging ? t("request.purging") : t("request.purgeConfirm")}
                    variants={[t("request.purgeConfirm"), t("request.purging")]}
                  />
                </button>
                <button type="button" className="btn btn-small btn-quiet" onClick={purge.close}>
                  {t("request.keep")}
                </button>
              </span>
            ) : (
              <button ref={purge.triggerRef} type="button" className="btn btn-small btn-danger-quiet" onClick={purge.open}>
                {t("request.purgeAll")}
              </button>
            )}
          </div>
        )}
      </div>
      <div className="message-slot" aria-live="polite">
        {message && <Notice tone={message.tone}>{message.text()}</Notice>}
      </div>
      {recs.length === 0 ? (
        <div className="empty">
          <p>{t("request.listEmpty")}</p>
        </div>
      ) : (
        <ul className="rows">
          {recs.map((r) => (
            <LocalRequestRow key={r.id} rec={r} phase={phaseOf(r, status(r.id))} linksUrl={cfg.linksUrl ?? null} />
          ))}
        </ul>
      )}
      <details className="import-details">
        <summary>{t("request.importSummary")}</summary>
        <RequestImport />
      </details>
    </section>
  );
}

/** A row-level problem: a catalog message, optionally with the underlying error explained. */
type RowProblem = { key: MsgKey; cause?: unknown } | { error: unknown };

function LocalRequestRow({ rec, phase, linksUrl }: { rec: StoredRequest; phase: RequestPhase | null; linksUrl: string | null }) {
  const { t, lang } = useI18n();
  const [panel, setPanel] = useState<"none" | "export" | "link">("none");
  const [problem, setProblem] = useState<RowProblem | null>(null);
  /** Set when the old keys couldn't be put back: export this record (the one the server knows). */
  const [mustExport, setMustExport] = useState<StoredRequest | null>(null);
  const replace = useConfirmSwap();
  const [replacing, setReplacing] = useState(false);
  const [replaced, setReplaced] = useState(false);
  useHoldReload(replacing); // new keys are generated and stored before the server learns them

  // Unknown (still checking, or the lookup failed): may still be open, so Revoke, never Forget,
  // which would drop the only key to a reply that may still come.
  const active = phase === "awaiting" || phase === "uploading" || phase === "provided" || phase === null;

  /**
   * New keys are stored locally (and read back) BEFORE the server learns the new public key, so
   * this browser can always open whatever reply arrives; see replaceRequestKeys.
   */
  const replaceKeys = async () => {
    setReplacing(true);
    setProblem(null);
    setMustExport(null);
    try {
      const kp = await generateRequestKeyPair();
      const result = await replaceRequestKeys(
        rec.id,
        { privateKey: b64uEncode(kp.ecPrivateKeyPkcs8), pqSeed: b64uEncode(kp.pqSeed), publicKey: b64uEncode(kp.publicKey) },
        (publicKey) => api.replaceRequestKey(rec.id, rec.manageToken, publicKey),
        // Read as the responder does: with the reply token from the stored label key.
        async () => (await api.getRequest(rec.id, await deriveReplyToken(b64uDecode(rec.labelKey)))).publicKey,
      );
      if (result.ok) {
        setReplaced(true);
        setPanel("link");
      } else if (result.reason === "store") {
        setProblem({ key: "request.replaceStoreFailed" });
      } else if (!result.restored) {
        setProblem({ key: "request.replaceRestoreFailed", cause: result.error });
        setMustExport(result.old);
        setPanel("none");
      } else {
        setProblem({ key: result.confirmed ? "request.replaceServerFailed" : "request.replaceUnconfirmed", cause: result.error });
        void checkStatus(rec, true);
      }
    } catch (e) {
      setProblem({ error: e });
    } finally {
      setReplacing(false);
      replace.close();
    }
  };

  const note =
    phase === "provided"
      ? t("request.noteProvided")
      : phase === "uploading"
        ? t("request.noteUploading")
        : phase === "collected"
          ? t("request.noteCollected")
          : phase === "awaiting"
            ? t("request.noteOpenUntil", { date: formatDateTime(rec.expiresAt) })
            : t("request.noteCreated", { when: formatRelative(rec.createdAt) });
  const current = loadRequest(rec.id) ?? rec;
  const title = rec.label || t("request.untitled");

  return (
    <li className="row" aria-label={title}>
      <div className="row-main">
        <span className="row-title">{title}</span>
        <span className="field-hint">{note}</span>
      </div>
      <RequestPhasePill phase={phase} />
      <div className="row-actions">
        {(phase === "awaiting" || phase === "uploading" || phase === "provided" || phase === "collected") && (
          <Link className="btn btn-small" to={`/inbox/${encodeURIComponent(rec.id)}`}>
            {t("request.openInbox")}
          </Link>
        )}
        {phase === "awaiting" && (
          <button type="button" className="btn btn-small btn-quiet" aria-expanded={panel === "link"} onClick={() => setPanel((p) => (p === "link" ? "none" : "link"))}>
            {t("request.copyLinkRow")}
          </button>
        )}
        <button type="button" className="btn btn-small btn-quiet" aria-expanded={panel === "export"} onClick={() => setPanel((p) => (p === "export" ? "none" : "export"))}>
          {t("request.export")}
        </button>
        {phase === "awaiting" &&
          (replace.confirming ? (
            <span className="row-confirm" role="group" aria-label={t("request.confirmReplace")}>
              <button ref={replace.confirmRef} type="button" className="btn btn-small btn-danger" disabled={replacing} onClick={replaceKeys}>
                <StableLabel
                  current={replacing ? t("request.replacing") : t("request.replaceKeys")}
                  variants={[t("request.replaceKeys"), t("request.replacing")]}
                />
              </button>
              <button type="button" className="btn btn-small btn-quiet" onClick={replace.close}>
                {t("request.keep")}
              </button>
            </span>
          ) : (
            <button ref={replace.triggerRef} type="button" className="btn btn-small btn-quiet" onClick={replace.open}>
              {t("request.replaceKeyPair")}
            </button>
          ))}
        {active ? (
          <RowConfirm
            label={t("request.revoke")}
            confirmLabel={t("request.revokeRequest")}
            onConfirm={async () => {
              try {
                await api.cancelRequest(rec.id, rec.manageToken);
                updateRequest(rec.id, { cancelled: true });
                setStatus(rec.id, "cancelled");
              } catch (e) {
                setProblem({ error: e });
              }
            }}
          />
        ) : (
          <RowConfirm label={t("request.forget")} confirmLabel={t("request.forgetKey")} onConfirm={() => forgetRequest(rec.id)} />
        )}
      </div>
      {replace.confirming && <p className="row-extra field-hint">{t("request.replaceHint")}</p>}
      {problem && (
        <div className="row-extra">
          <Notice tone="error" title={"key" in problem ? t(problem.key as "request.replaceStoreFailed") : undefined}>
            {"key" in problem
              ? problem.cause !== undefined
                ? describeError(problem.cause, {}, lang)
                : null
              : describeError(problem.error, DELETE_OVERRIDES, lang)}
          </Notice>
        </div>
      )}
      {mustExport && (
        <div className="row-extra">
          <ExportPanel rec={mustExport} />
        </div>
      )}
      {panel === "link" && (
        <div className="row-extra">
          {replaced && <Notice tone="success">{t("request.replaced")}</Notice>}
          <RespondLinkField rec={current} linksUrl={linksUrl} />
        </div>
      )}
      {panel === "export" && !mustExport && (
        <div className="row-extra">
          <ExportPanel rec={current} />
        </div>
      )}
    </li>
  );
}

function RespondLinkField({ rec, linksUrl }: { rec: StoredRequest; linksUrl: string | null }) {
  const [link, setLink] = useState("");
  useEffect(() => {
    let live = true;
    respondLink(rec, linkBase(linksUrl)).then((l) => live && setLink(l));
    return () => {
      live = false;
    };
  }, [rec, linksUrl]);
  const { t } = useI18n();
  return <CopyField label={t("request.linkToSend")} value={link} copyLabel={t("request.copyLink")} />;
}
