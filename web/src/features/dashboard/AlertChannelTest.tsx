import { useEffect, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { ApiClientError } from '../../api/client';
import { testAlertChannel, type AlertTestChannel } from '../account/api';

interface Props {
  channel: AlertTestChannel;
  blocked: boolean;
}

export function AlertChannelTest({ channel, blocked }: Props) {
  const { t } = useTranslation('settings');
  const [cooldown, setCooldown] = useState(false);
  const test = useMutation({
    mutationFn: () => testAlertChannel(channel),
    retry: false,
    onSettled: () => setCooldown(true),
  });
  useEffect(() => {
    if (!cooldown) return;
    const timer = window.setTimeout(() => setCooldown(false), 30_000);
    return () => window.clearTimeout(timer);
  }, [cooldown]);
  const status = test.isError
    ? (test.error instanceof ApiClientError && test.error.status === 429 ? 'limited' : 'unknown')
    : test.data;
  return (
    <div className="flex flex-wrap items-center gap-3" data-alert-test={channel}>
      <button type="button" className="rv-btn" disabled={blocked || cooldown || test.isPending}
        onClick={() => test.mutate()}>
        {t(test.isPending ? 'alertTest.sending' : `alertTest.${channel}`)}
      </button>
      {blocked && <span className="text-sm text-muted-foreground">{t('alertTest.saveFirst')}</span>}
      {!blocked && status && <span role="status" className="text-sm">{t(`alertTest.${status}`)}</span>}
    </div>
  );
}
