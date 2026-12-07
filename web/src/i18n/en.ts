/** English catalog (the reference: every other language must have exactly these keys and placeholders). */
import { common } from "./en/common";
import { errors } from "./en/errors";
import { create } from "./en/create";
import { fields } from "./en/fields";
import { generator } from "./en/generator";
import { open } from "./en/open";
import { respond } from "./en/respond";
import { request } from "./en/request";
import { inbox } from "./en/inbox";
import { receipts } from "./en/receipts";
import { dashboard } from "./en/dashboard";
import { help } from "./en/help";
import { validation } from "./en/validation";

export const en = {
  ...common,
  ...errors,
  ...create,
  ...fields,
  ...generator,
  ...open,
  ...respond,
  ...request,
  ...inbox,
  ...receipts,
  ...dashboard,
  ...help,
  ...validation,
} as const;
