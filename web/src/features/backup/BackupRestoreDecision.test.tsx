import type { ComponentProps } from 'react';
import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { describe, expect, it, vi } from 'vitest';
import en from '../../locales/en/backup.json';
import zh from '../../locales/zh/backup.json';
import { BackupRestoreDecision, BackupScopeNotice } from './BackupRestoreDecision';
import type { RestoreDryRunReport } from './api';

const copy = { en, zh };
const firstReceipt = { fileName: 'first-confirmed <archive>.rvbk', archiveCreatedAt: -1700000001 };

const report: RestoreDryRunReport = {
  manifest: {
    format: 1,
    created_at_unix: 1_800_000_000,
    cluster_epoch: 'fixture-epoch',
    migrations: ['fixture-migration'],
    db_len: 8192,
    app_version: 'fixture-version',
  },
  ca_verified: true,
  requires_offline_import: false,
};

async function renderBackup(
  language: keyof typeof copy,
  overrides: Partial<ComponentProps<typeof BackupRestoreDecision>> = {},
) {
  const i18n = createInstance();
  await i18n.init({ lng: language, resources: { [language]: { backup: copy[language] } } });
  return renderToStaticMarkup(
    <I18nextProvider i18n={i18n}>
      <BackupScopeNotice />
      <BackupRestoreDecision
        report={report}
        confirmed={false}
        onConfirm={vi.fn()}
        disabled={false}
        staging={false}
        receipt={null}
        onStage={vi.fn()}
        {...overrides}
      />
    </I18nextProvider>,
  );
}

function stageButton(markup: string): string {
  return markup.match(/<button\b[^>]*>[^<]*<\/button>/)?.[0] ?? '';
}

describe('backup restore decision', () => {
  it.each(['en', 'zh'] as const)('directs external databases to offline import in %s', async (language) => {
    const markup = await renderBackup(language, {
      report: { ...report, requires_offline_import: true },
      confirmed: true,
    });
    expect(markup).toContain(copy[language].restore.offlineImport);
    expect(markup).not.toContain('type="checkbox"');
    expect(stageButton(markup)).toBe('');
  });
  it('does not offer staging without an archive preflight report', async () => {
    const markup = await renderBackup('zh', { report: null });
    expect(markup).toContain(zh.scope.body);
    expect(stageButton(markup)).toBe('');
    expect(markup).not.toContain(zh.restore.result.title);
  });

  it.each(['en', 'zh'] as const)(
    'shows the operator checks even after a passed preflight (%s)',
    async (language) => {
      const markup = await renderBackup(language);
      const { scope, restore } = copy[language];
      expect(markup).toContain(scope.body);
      expect(markup).toContain(restore.result.caOk);
      expect(markup).toContain(restore.preflightScope);
      expect(markup).toContain(restore.isolationWarning);
      expect(markup).toContain(restore.confirmCheckbox);
      expect(markup).toMatch(/type="checkbox"[^>]*aria-describedby="[^"]+"/);
      expect(stageButton(markup)).toContain(restore.stage);
      expect(stageButton(markup)).toContain('disabled=');
      expect(markup).not.toContain(restore.staged);
    },
  );

  it('blocks staging after a failed CA check even if confirmation was already selected', async () => {
    const markup = await renderBackup('en', { report: { ...report, ca_verified: false }, confirmed: true });
    expect(markup).toContain(en.restore.result.caFailed);
    expect(markup).toMatch(/type="checkbox"[^>]*disabled=/);
    expect(stageButton(markup)).toContain('disabled=');
  });

  it('retains confirmation and busy gating and calls the last confirmed result historical', async () => {
    const ready = await renderBackup('en', { confirmed: true });
    expect(stageButton(ready)).toContain(en.restore.stage);
    expect(stageButton(ready)).not.toContain('disabled=');
    const busy = await renderBackup('en', { confirmed: true, disabled: true, staging: true });
    expect(stageButton(busy)).toContain(en.restore.staging);
    expect(stageButton(busy)).toContain('disabled=');
    const staged = await renderBackup('en', { confirmed: true, receipt: firstReceipt });
    expect(staged).toContain(en.restore.lastStageReceipt);
    expect(staged).toContain(en.restore.staged);
    expect(staged).toContain(en.restore.isolationWarning);
  });

  it.each(['en', 'zh'] as const)('keeps the historical receipt and warnings without a current preflight (%s)', async (language) => {
    const markup = await renderBackup(language, { report: null, confirmed: true, receipt: firstReceipt });
    const { restore } = copy[language];
    expect(markup).toContain(restore.lastStageReceipt);
    expect(markup).toContain(restore.stagedFile);
    expect(markup).toContain('first-confirmed &lt;archive&gt;.rvbk');
    expect(markup).toContain('-1700000001');
    expect(markup).toContain(restore.staged);
    const history = markup.match(/<div role="status"[^>]*>[\s\S]*?<\/div>/)?.[0] ?? '';
    expect(history).toMatch(language === 'zh' ? /重启/ : /restart/i);
    expect(markup).toContain(restore.epochWarning);
    expect(markup).toContain(restore.preflightScope);
    expect(markup).toContain(restore.isolationWarning);
    expect(markup).not.toContain(restore.result.title);
    expect(markup).not.toContain(restore.confirmCheckbox);
    expect(stageButton(markup)).toBe('');
  });

  it('keeps the confirmed filename and archive time independent from a new preflight', async () => {
    const nextReport = {
      ...report, manifest: { ...report.manifest, created_at_unix: 1800000002, cluster_epoch: 'different-preflight' },
    };
    const markup = await renderBackup('en', { report: nextReport, receipt: firstReceipt });
    const history = markup.match(/<div role="status"[^>]*>[\s\S]*?<\/div>/)?.[0] ?? '';
    expect(markup).toContain('different-preflight');
    expect(markup).toContain('1800000002');
    expect(history).toContain('first-confirmed &lt;archive&gt;.rvbk');
    expect(history).toContain('-1700000001');
    expect(history).not.toContain('1800000002');
    expect(stageButton(markup)).toContain('disabled=');
  });
});
