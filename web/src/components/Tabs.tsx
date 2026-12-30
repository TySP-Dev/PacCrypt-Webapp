import type { ReactNode } from 'react';

/** A tab list with its panel. The arrow keys come from arrowKeys.ts. */
export function Tabs<T extends string>({
  id,
  label,
  tabs,
  value,
  onChange,
  children,
}: {
  id: string;
  label: string;
  tabs: { id: T; text: ReactNode }[];
  value: T;
  onChange: (t: T) => void;
  /** The open panel. */
  children: ReactNode;
}) {
  return (
    <>
      <div className="seg tabs" role="tablist" aria-label={label}>
        {tabs.map((t) => (
          <button
            key={t.id}
            role="tab"
            id={`${id}-tab-${t.id}`}
            aria-selected={value === t.id}
            aria-controls={`${id}-panel`}
            tabIndex={value === t.id ? 0 : -1}
            className={value === t.id ? 'on' : ''}
            onClick={() => onChange(t.id)}
          >
            {t.text}
          </button>
        ))}
      </div>
      <div role="tabpanel" id={`${id}-panel`} aria-labelledby={`${id}-tab-${value}`} tabIndex={0}>
        {children}
      </div>
    </>
  );
}
