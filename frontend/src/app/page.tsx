"use client";
import React, { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { ShieldCheck, LogIn, UserPlus } from 'lucide-react';
import { useAuth } from '@/context/AuthContext';
import { Button, Field, inputClass } from '@/components/ui';
import { fetchSetupStatus, registerUser, signIn } from '@/lib/api';

export default function LoginPage() {
  const { token, ready, login } = useAuth();
  const router = useRouter();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [firstUser, setFirstUser] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (ready && token) router.replace('/dashboard');
  }, [ready, token, router]);

  useEffect(() => {
    fetchSetupStatus()
      .then(s => setFirstUser(s.needs_first_user))
      .catch(e => setError(`Couldn't reach the EIRA API (${(e as Error).message}).`));
  }, []);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (firstUser) await registerUser(email.trim(), password);
      login(await signIn(email.trim(), password));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen grid place-items-center bg-canvas text-fg px-4">
      <div className="w-full max-w-sm rounded-lg border border-line bg-panel p-6">
        <div className="flex items-center gap-2 mb-6">
          <div className="size-7 rounded-md bg-accent/15 text-accent grid place-items-center">
            <ShieldCheck size={16} />
          </div>
          <span className="font-semibold tracking-tight">EIRA</span>
          <span className="ml-auto text-[11px] text-fg-subtle">IR console</span>
        </div>
        <h1 className="text-lg font-semibold tracking-tight">{firstUser ? 'Create the first account' : 'Sign in'}</h1>
        {firstUser && (
          <p className="mt-1 text-[13px] text-fg-muted">
            No accounts exist yet. This one can add others later; nobody else can sign up on their own.
          </p>
        )}
        <form className="mt-5 space-y-3.5" onSubmit={submit}>
          <Field label="Email">
            <input type="email" required autoComplete="username" value={email}
              onChange={e => setEmail(e.target.value)} className={inputClass} />
          </Field>
          <Field label="Password" hint={firstUser ? 'At least 8 characters.' : undefined}>
            <input type="password" required minLength={firstUser ? 8 : undefined}
              autoComplete={firstUser ? 'new-password' : 'current-password'} value={password}
              onChange={e => setPassword(e.target.value)} className={inputClass} />
          </Field>
          {error && <p className="text-[13px] text-danger">{error}</p>}
          <Button type="submit" variant="primary" className="w-full" loading={busy} disabled={firstUser === null}
            icon={firstUser ? <UserPlus size={14} /> : <LogIn size={14} />}>
            {firstUser ? 'Create account' : 'Sign in'}
          </Button>
        </form>
      </div>
    </div>
  );
}
