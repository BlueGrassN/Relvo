import i18n from '../lib/i18n';
import enBackup from '../locales/en/backup.json';
import enBilling from '../locales/en/billing.json';
import enBulk from '../locales/en/bulk.json';
import enConsole from '../locales/en/console.json';
import enDiag from '../locales/en/diag.json';
import enImport from '../locales/en/import.json';
import enLimits from '../locales/en/limits.json';
import enNodes from '../locales/en/nodes.json';
import enPaths from '../locales/en/paths.json';
import enSettings from '../locales/en/settings.json';
import zhBackup from '../locales/zh/backup.json';
import zhBilling from '../locales/zh/billing.json';
import zhBulk from '../locales/zh/bulk.json';
import zhConsole from '../locales/zh/console.json';
import zhDiag from '../locales/zh/diag.json';
import zhImport from '../locales/zh/import.json';
import zhLimits from '../locales/zh/limits.json';
import zhNodes from '../locales/zh/nodes.json';
import zhPaths from '../locales/zh/paths.json';
import zhSettings from '../locales/zh/settings.json';

// Loaded with the authenticated shell, before any guarded page mounts.
// Install both languages together so switching languages needs no network.
const resources = {
  zh: {
    nodes: zhNodes,
    paths: zhPaths,
    limits: zhLimits,
    billing: zhBilling,
    bulk: zhBulk,
    console: zhConsole,
    diag: zhDiag,
    settings: zhSettings,
    backup: zhBackup,
    import: zhImport,
  },
  en: {
    nodes: enNodes,
    paths: enPaths,
    limits: enLimits,
    billing: enBilling,
    bulk: enBulk,
    console: enConsole,
    diag: enDiag,
    settings: enSettings,
    backup: enBackup,
    import: enImport,
  },
};

for (const [language, namespaces] of Object.entries(resources)) {
  for (const [namespace, messages] of Object.entries(namespaces)) {
    i18n.addResourceBundle(language, namespace, messages);
  }
}
