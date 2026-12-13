"use client";
import React from 'react';
import { Loader2 } from 'lucide-react';

const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(' ');

export function PageHeader({ title, description, actions }: {
  title: string;
  description?: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 mb-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-fg">{title}</h1>
        {description && <p className="mt-1 text-sm text-fg-muted">{description}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Card({ title, actions, children, className, bodyClassName }: {
  title?: React.ReactNode;
  actions?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={cx('relative min-w-0 rounded-lg border border-line bg-panel', className)}>
      {(title || actions) && (
        <header className="flex items-center justify-between gap-3 border-b border-line px-4 h-11">
          <h2 className="text-[13px] font-medium text-fg">{title}</h2>
          {actions}
        </header>
      )}
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';

export function Button({ variant = 'secondary', size = 'md', loading, icon, children, className, disabled, ...props }:
  React.ButtonHTMLAttributes<HTMLButtonElement> & {
    variant?: ButtonVariant;
    size?: 'sm' | 'md';
    loading?: boolean;
    icon?: React.ReactNode;
  }) {
  const variants: Record<ButtonVariant, string> = {
    primary: 'bg-accent text-white hover:bg-accent-hover border-transparent',
    secondary: 'bg-raised text-fg border-line-strong hover:bg-line',
    ghost: 'bg-transparent text-fg-muted border-transparent hover:bg-raised hover:text-fg',
    danger: 'bg-transparent text-danger border-transparent hover:bg-danger/10',
  };
  return (
    <button
      {...props}
      disabled={disabled || loading}
      className={cx(
        'inline-flex items-center justify-center gap-1.5 rounded-md border font-medium transition-colors',
        'disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap',
        size === 'sm' ? 'h-7 px-2.5 text-xs' : 'h-8 px-3 text-[13px]',
        variants[variant],
        className,
      )}
    >
      {loading ? <Loader2 size={14} className="animate-spin" /> : icon}
      {children}
    </button>
  );
}

const STATUS_STYLES: Record<string, { dot: string; text: string; label: string }> = {
  completed: { dot: 'bg-ok', text: 'text-fg-muted', label: 'Completed' },
  running: { dot: 'bg-accent animate-pulse', text: 'text-fg', label: 'Running' },
  pending: { dot: 'bg-fg-subtle', text: 'text-fg-muted', label: 'Queued' },
  failed: { dot: 'bg-danger', text: 'text-danger', label: 'Failed' },
};

export function StatusBadge({ status }: { status: string }) {
  const s = STATUS_STYLES[status] ?? { dot: 'bg-fg-subtle', text: 'text-fg-muted', label: status };
  return (
    <span className={cx('inline-flex items-center gap-1.5 text-xs', s.text)}>
      <span className={cx('size-1.5 rounded-full', s.dot)} />
      {s.label}
    </span>
  );
}

export const SEVERITY_STYLES: Record<string, { badge: string; bar: string }> = {
  critical: { badge: 'text-danger bg-danger/10 ring-danger/25', bar: 'bg-danger' },
  high: { badge: 'text-orange bg-orange/10 ring-orange/25', bar: 'bg-orange' },
  medium: { badge: 'text-warn bg-warn/10 ring-warn/25', bar: 'bg-warn' },
  low: { badge: 'text-fg-muted bg-raised ring-line-strong', bar: 'bg-fg-subtle' },
  info: { badge: 'text-fg-muted bg-raised ring-line-strong', bar: 'bg-line-strong' },
};

export function SeverityBadge({ severity }: { severity: string | null }) {
  const key = (severity ?? 'info').toLowerCase();
  const s = SEVERITY_STYLES[key] ?? SEVERITY_STYLES.info;
  return (
    <span className={cx('inline-flex items-center rounded px-1.5 py-0.5 text-[11px] font-medium ring-1 ring-inset', s.badge)}>
      {severity ?? 'Info'}
    </span>
  );
}

export function EmptyState({ icon, title, description, action }: {
  icon?: React.ReactNode;
  title: string;
  description?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center text-center px-6 py-12">
      {icon && <div className="mb-3 text-fg-subtle">{icon}</div>}
      <p className="text-sm font-medium text-fg">{title}</p>
      {description && <p className="mt-1 max-w-sm text-[13px] text-fg-muted">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cx('animate-pulse rounded bg-raised', className)} />;
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-xs font-medium text-fg-muted">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-fg-subtle">{hint}</span>}
    </label>
  );
}

export const inputClass =
  'w-full h-8 rounded-md border border-line-strong bg-canvas px-2.5 text-[13px] text-fg placeholder:text-fg-subtle ' +
  'focus:outline-none focus:border-accent focus:ring-2 focus:ring-accent/20 transition-colors';

// `relative` keeps sr-only labels inside the table's scroll container.
export const th = 'relative px-4 h-9 text-left text-xs font-medium text-fg-subtle';
export const td = 'px-4 py-3 align-middle';
