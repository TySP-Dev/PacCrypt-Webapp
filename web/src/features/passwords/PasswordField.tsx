import { useRef, useState } from 'react';
import { SettingsButton } from '../../components/SettingsButton';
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

/** A password field with Generate inside it, and a settings button if the caller has a panel for it. */
export function PasswordField({
  field,
  id,
  label,
  placeholder,
  settings = false,
  onSettings,
}: {
  field: ReturnType<typeof usePasswordField>;
  id: string;
  label: string;
  placeholder?: string;
  settings?: boolean;
  onSettings?: () => void;
}) {
  const { input, initial, visible, generate, typed } = field;
  return (
    <div className={`withbtns ${onSettings ? 'two' : 'wideb'}`}>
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
        {onSettings && (
          <SettingsButton
            id={`${id}Opts`}
            label={`Password settings: ${label}`}
            open={settings}
            onClick={onSettings}
          />
        )}
      </span>
    </div>
  );
}
