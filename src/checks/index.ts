import type { Check } from "../types.js";
import { aiCallsFromBrowser, envFileCommitted, hardcodedSecrets, missingRls, publicEnvSecrets, serviceRoleInClient } from "./security.js";
import { noCi, noErrorTracking, noMigrations, noTests } from "./project.js";

export const CUSTOM_CHECKS: Check[] = [
  serviceRoleInClient,
  publicEnvSecrets,
  hardcodedSecrets,
  aiCallsFromBrowser,
  envFileCommitted,
  missingRls,
  noTests,
  noCi,
  noErrorTracking,
  noMigrations,
];
