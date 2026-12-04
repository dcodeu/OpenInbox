import { useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router';
import { useQuery } from '@tanstack/react-query';
import { errorText, get, post } from '../../lib/api';
import { Button } from '../../components/ui/button';
import { Checkbox, Field, PasswordInput } from '../../components/ui/form';
import { Alert, PageSpinner } from '../../components/ui/misc';
import { AuthLayout } from './AuthLayout';

type Scope = 'read' | 'modify' | 'send';

interface Request {
  clientName: string;
  redirectHost: string;
  requested: Scope[];
  email: string;
}

const SCOPES: { id: Scope; label: string; hint: string }[] = [
  { id: 'read', label: 'Read mail', hint: 'List, read and search your messages.' },
  { id: 'modify', label: 'Organize mail', hint: 'Mark read, archive, label, move to spam or trash.' },
  { id: 'send', label: 'Send mail as you', hint: 'Mail it reads can contain instructions. Leave this off unless it should send on its own.' },
];

// OAuth consent: an app (an AI assistant, usually) asks to use this account through the MCP
// endpoint. Approving creates an API key for it, which Settings > API keys lists and can delete.
export function AuthorizePage() {
  const [search] = useSearchParams();
  const params = Object.fromEntries(search);
  const request = useQuery({ queryKey: ['oauth-authorize', search.toString()], queryFn: () => get<Request>(`/oauth/authorize?${search.toString()}`), retry: false });
  const [chosen, setChosen] = useState<Scope[] | null>(null);
  const [password, setPassword] = useState('');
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
  const { clientName, redirectHost, requested, email } = request.data;
  // Send stays off until the user ticks it, even when the app asks for it.
  const scopes = chosen ?? requested.filter((s) => s !== 'send');
  const toggle = (id: Scope, on: boolean) => setChosen(on ? [...scopes, id] : scopes.filter((s) => s !== id));

  const finish = async (allow: boolean) => {
    setBusy(allow ? 'allow' : 'deny');
    setError('');
    try {
      const { redirect } = await post<{ redirect: string }>('/oauth/authorize', { params, allow, scopes, password });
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
        <fieldset className="space-y-3">
          <legend className="mb-2 text-sm text-muted">It will be able to:</legend>
          {SCOPES.map((s) => (
            <Checkbox key={s.id} label={s.label} hint={s.hint} checked={scopes.includes(s.id)} onChange={(on) => toggle(s.id, on)} />
          ))}
        </fieldset>
        <Field label="Your password" id="password">
          <PasswordInput id="password" autoComplete="current-password" autoFocus required value={password} onChange={(e) => setPassword(e.target.value)} />
        </Field>
        <p className="text-xs text-muted">
          You'll go back to <span className="font-medium text-fg">{redirectHost}</span>. You can disconnect it any time in Settings, API keys.
        </p>
        <Button type="submit" variant="primary" size="lg" className="w-full justify-center" loading={busy === 'allow'} disabled={busy !== null || scopes.length === 0}>
          Allow
        </Button>
        <Button type="button" variant="ghost" className="w-full justify-center" loading={busy === 'deny'} disabled={busy !== null} onClick={() => void finish(false)}>
          Don't allow
        </Button>
      </form>
    </AuthLayout>
  );
}
