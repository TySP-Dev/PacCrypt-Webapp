import { useRef, useState } from 'react';
import { Icon } from '../../app/Sprite';
import { copyText } from '../../app/clipboard';
import { describeError } from '../../crypto/rpc';
import { toast } from '../../state/toasts';
import { makePassword } from './generator';

/** A password field's state: what it holds, and whether the generator put it there. */
export function usePasswordField(initial: string | null = null) {
  const input = useRef<HTMLInputElement | null>(null);
  /** The last generated password put in the field. */
  const [made, setMade] = useState(initial);
  const [visible, setVisible] = useState(false);
  const [generated, setGenerated] = useState(!!initial);
  const turn = useRef(0);
  const generate = async () => {
    const mine = ++turn.current;
    try {
      const pw = await makePassword();
      if (mine !== turn.current || !input.current) return;
      input.current.value = pw;
      setMade(pw);
      setGenerated(true);
      setVisible(true);
    } catch (e) {
      toast(describeError(e), { kind: 'warn' });
    }
  };
  return {
    input,
    initial,
    visible,
    generated,
    generate,
    /** For a changed setting: only a generated password is replaced, never one that was typed. */
    refresh: () => {
      if (generated) void generate();
    },
    typed: (value: string) => {
      turn.current++; // a password still being made must not replace this
      const same = !!made && value === made;
      setGenerated(same);
      if (!same) setVisible(false);
    },
    /** Reads the field and empties it. */
    take: () => {
      const value = input.current?.value ?? '';
      if (input.current) input.current.value = '';
      turn.current++;
      setMade(null);
      setGenerated(false);
      setVisible(false);
      return { value, generated };
    },
  };
}

/** A password field with Generate and a settings button. The settings themselves go where the caller wants. */
export function PasswordField({
  field,
  id,
  label,
  placeholder,
  settings,
  onSettings,
  stack,
  copy,
}: {
  field: ReturnType<typeof usePasswordField>;
  id: string;
  label: string;
  placeholder?: string;
  settings: boolean;
  onSettings: () => void;
  /** Buttons under the field, for narrow columns. */
  stack?: boolean;
  /** Offer to copy a generated password, when nothing else will keep it. */
  copy?: boolean;
}) {
  const { input, initial, visible, generated, generate, typed } = field;
  return (
    <div className={`withbtns two${stack ? ' stack' : ''}`}>
      <input
        ref={input}
        className="field"
        id={id}
        type={visible ? 'text' : 'password'}
        placeholder={placeholder}
        aria-label={label}
        autoComplete="new-password"
        spellCheck={false}
        defaultValue={initial ?? ''}
        onChange={(e) => typed(e.target.value)}
      />
      <span className="in">
        <button
          className="btn sm"
          id={`${id}Gen`}
          aria-label={`Generate: ${label}`}
          onClick={() => void generate()}
        >
          Generate
        </button>
        {copy && generated && (
          <button
            className="btn sm"
            id={`${id}Copy`}
            aria-label={`Copy: ${label}`}
            onClick={() =>
              void copyText(input.current?.value ?? '', { label: `Copied: ${label}`, clearAfterMs: 30_000 })
            }
          >
            Copy
          </button>
        )}
        <button
          className="btn sm ghost sq"
          id={`${id}Opts`}
          data-tip="Password settings"
          aria-label={`Password settings: ${label}`}
          aria-expanded={settings}
          onClick={onSettings}
        >
          <Icon id="sliders" small />
        </button>
      </span>
    </div>
  );
}
