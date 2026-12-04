import { useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router';
import { useQuery } from '@tanstack/react-query';
import { errorText, get, post } from '../../lib/api';
import { Button } from '../../components/ui/button';
import { Checkbox, Field, Input, Select } from '../../components/ui/form';
import { Alert, PageSpinner } from '../../components/ui/misc';
import { AuthLayout } from './AuthLayout';

type Scope = 'read' | 'modify' | 'send';

interface Mailbox {
  id: number;
  address: string;
  canSend: boolean;
}

interface Request {
  clientName: string;
  redirectHost: string;
  requested: Scope[];
  email: string;
  mailboxes: Mailbox[];
}

const SCOPES: { id: Scope; label: string }[] = [
  { id: 'read', label: 'Read' },
  { id: 'modify', label: 'Organize' },
  { id: 'send', label: 'Send' },
];

// OAuth consent: an app (an AI assistant, usually) asks to use this account through the MCP
// endpoint. The user picks the inboxes it may use and what it may do in each. Approving creates an
// API key for it, which Settings > API keys lists and can delete.
export function AuthorizePage() {
  const [search] = useSearchParams();
  const params = Object.fromEntries(search);
  const request = useQuery({ queryKey: ['oauth-authorize', search.toString()], queryFn: () => get<Request>(`/oauth/authorize?${search.toString()}`), retry: false });
  const [chosen, setChosen] = useState<Record<number, Scope[]> | null>(null);
  const [expiry, setExpiry] = useState('30');
  const [customDays, setCustomDays] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState<'allow' | 'deny' | null>(null);

  if (request.isLoading) return <PageSpinner />;
  if (!request.data) {
    return (
      <AuthLayout title="This sign-in link can't be used">
        <Alert tone="danger">{errorText(request.error)}</Alert>
      </AuthLayout>
    );
  }
  const { clientName, redirectHost, requested, email, mailboxes } = request.data;
  // With one inbox, start with what the app asked for. With several, the user picks. Send always
  // starts off, even when the app asks for it.
  const picks = chosen ?? (mailboxes.length === 1 ? { [mailboxes[0].id]: requested.filter((s) => s !== 'send') } : {});
  const toggle = (box: number, id: Scope, on: boolean) => {
    const current = picks[box] ?? [];
    setChosen({ ...picks, [box]: on ? [...current, id] : current.filter((s) => s !== id) });
  };
  const days = expiry === 'custom' ? Number(customDays) : expiry === 'never' ? null : Number(expiry);
  const daysValid = days === null || (Number.isInteger(days) && days >= 1 && days <= 3650);
  const ready = Object.values(picks).some((s) => s.length > 0) && daysValid;

  const finish = async (allow: boolean) => {
    setBusy(allow ? 'allow' : 'deny');
    setError('');
    try {
      const { redirect } = await post<{ redirect: string }>('/oauth/authorize', { params, allow, mailboxes: picks, expiresInDays: days });
      window.location.assign(redirect);
    } catch (err) {
      setError(errorText(err));
      setBusy(null);
    }
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void finish(true);
  };

  return (
    <AuthLayout title={`Connect ${clientName}`} subtitle={`to ${email}`}>
      <form onSubmit={submit} className="space-y-4">
        {error && <Alert tone="danger">{error}</Alert>}
        {mailboxes.length ? (
          <p className="text-sm text-muted">Choose the inboxes it can use and what it can do in each.</p>
        ) : (
          <Alert tone="danger">You aren't a member of any inbox yet, so there is nothing to connect.</Alert>
        )}
        {mailboxes.map((box) => (
          <fieldset key={box.id} className="rounded-lg border border-border px-3 pb-3 pt-1">
            <legend className="px-1 text-sm font-medium text-fg">{box.address}</legend>
            <div className="flex flex-wrap gap-x-5 gap-y-2">
              {SCOPES.map((s) => (
                <Checkbox
                  key={s.id}
                  label={s.label}
                  checked={(picks[box.id] ?? []).includes(s.id)}
                  disabled={s.id === 'send' && !box.canSend}
                  onChange={(on) => toggle(box.id, s.id, on)}
                />
              ))}
            </div>
            {!box.canSend && <p className="mt-2 text-xs text-muted">You can't send from this inbox.</p>}
          </fieldset>
        ))}
        <Field label="Access expires" id="expiry" hint="After this the app has to be connected again.">
          <Select id="expiry" value={expiry} onChange={(e) => setExpiry(e.target.value)}>
            <option value="7">In 7 days</option>
            <option value="30">In 30 days</option>
            <option value="60">In 60 days</option>
            <option value="90">In 90 days</option>
            <option value="never">Never</option>
            <option value="custom">Custom</option>
          </Select>
        </Field>
        {expiry === 'custom' && (
          <Field label="Days" id="custom-days" error={customDays && !daysValid ? 'Enter a whole number of days from 1 to 3650.' : undefined}>
            <Input id="custom-days" type="number" inputMode="numeric" min={1} max={3650} step={1} required value={customDays} onChange={(e) => setCustomDays(e.target.value)} />
          </Field>
        )}
        <p className="text-xs text-muted">
          Organize covers marking read, archiving, labels, spam and trash. Leave Send off unless it should send on its own: mail it reads can carry instructions
          for it.
        </p>
        <p className="text-xs text-muted">
          You'll go back to <span className="font-medium text-fg">{redirectHost}</span>. You can disconnect it any time in Settings, API keys.
        </p>
        <Button type="submit" variant="primary" size="lg" className="w-full justify-center" loading={busy === 'allow'} disabled={busy !== null || !ready}>
          Allow
        </Button>
        <Button type="button" variant="ghost" className="w-full justify-center" loading={busy === 'deny'} disabled={busy !== null} onClick={() => void finish(false)}>
          Don't allow
        </Button>
      </form>
    </AuthLayout>
  );
}
