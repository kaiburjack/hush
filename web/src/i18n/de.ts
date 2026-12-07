/** German catalog (formal "Sie"). Must have exactly the keys and placeholders of en.ts (checked in check.ts and catalog.test.ts). */
import { common } from "./de/common";
import { errors } from "./de/errors";
import { create } from "./de/create";
import { fields } from "./de/fields";
import { generator } from "./de/generator";
import { open } from "./de/open";
import { respond } from "./de/respond";
import { request } from "./de/request";
import { inbox } from "./de/inbox";
import { receipts } from "./de/receipts";
import { dashboard } from "./de/dashboard";
import { help } from "./de/help";
import { validation } from "./de/validation";

export const de = {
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
