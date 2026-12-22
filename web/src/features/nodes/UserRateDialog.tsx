import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Gauge } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Panel, usePanel } from '../../components/shared/Panel';
import { FormField } from '../../components/shared/FormField';
import { getUserRate, nodeErrorKey, setUserRate, type NodeResponse, type NodeUserRate } from './api';

interface Props {
  node: NodeResponse;
  onClose: () => void;
  onSaved: () => void;
}

function validRate(value: string) {
  return /^\d+$/.test(value) && Number.isSafeInteger(Number(value)) && Number(value) % 8 === 0;
}

export function UserRateDialog({ node, onClose, onSaved }: Props) {
  const { t } = useTranslation('nodes');
  const panel = usePanel(onClose);
  const [user, setUser] = useState('');
  const [up, setUp] = useState('');
  const [down, setDown] = useState('');
  const [issue, setIssue] = useState('');
  const load = useMutation({
    mutationFn: (id: string) => getUserRate(node.id, id),
    onSuccess: (rate) => {
      setUp(String(rate.upload_bps));
      setDown(String(rate.download_bps));
    },
  });
  const save = useMutation({
    mutationFn: (rate: NodeUserRate) => setUserRate(node.id, user.trim(), rate),
    onSuccess: () => { onSaved(); panel.close(); },
  });
  const busy = load.isPending || save.isPending;
  const submit = () => {
    setIssue('');
    const id = user.trim();
    if (!/^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i.test(id)) return setIssue(t('userRate.invalidId'));
    if (!load.isSuccess) return load.mutate(id);
    if (!validRate(up) || !validRate(down)) return setIssue(t('userRate.invalidRate'));
    save.mutate({ upload_bps: Number(up), download_bps: Number(down) });
  };
  const error = load.error ?? save.error;
  return (
    <Panel panel={panel} title={t('userRate.title')} icon={Gauge} busy={busy}>
      <form id="node-user-rate" className="rv-panel-body space-y-4" onSubmit={(event) => { event.preventDefault(); submit(); }}>
        <p className="font-medium">{node.name}</p>
        <FormField id="node-rate-owner" label={t('userRate.user')}>
          <input id="node-rate-owner" value={user} data-initial-focus autoComplete="off" className="rv-field" disabled={busy}
            onChange={(event) => {
              setUser(event.target.value);
              load.reset();
              save.reset();
              setIssue('');
            }} />
        </FormField>
        {load.isSuccess && <>
          <p className="text-sm text-muted-foreground">{t('userRate.hint')}</p>
          <div className="grid gap-4 sm:grid-cols-2">
            <FormField id="node-rate-up" label={t('userRate.upload')}>
              <input id="node-rate-up" value={up} onChange={(event) => setUp(event.target.value)}
                className="rv-field" inputMode="numeric" disabled={busy} />
            </FormField>
            <FormField id="node-rate-down" label={t('userRate.download')}>
              <input id="node-rate-down" value={down} onChange={(event) => setDown(event.target.value)}
                className="rv-field" inputMode="numeric" disabled={busy} />
            </FormField>
          </div>
        </>}
        {(issue || error) && <p role="alert" className="text-danger">{issue || t(nodeErrorKey(error))}</p>}
      </form>
      <footer className="rv-panel-foot">
        <button type="button" disabled={busy} className="rv-btn" onClick={panel.close}>{t('actions.close')}</button>
        <button type="submit" form="node-user-rate" disabled={busy} className="rv-btn rv-primary">
          {t(load.isSuccess ? 'actions.save' : 'userRate.load')}
        </button>
      </footer>
    </Panel>
  );
}
