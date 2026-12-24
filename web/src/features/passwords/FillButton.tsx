import { toast } from '../../state/toasts';
import { useGenerator } from './generator';

/** Hands the password shown in the generator to a password field. */
export function FillButton({ onFill }: { onFill: (password: string) => void }) {
  const pw = useGenerator((s) => s.pw);
  return (
    <button
      className="btn sm"
      data-fill
      data-tip="Use the password from the generator"
      disabled={!pw}
      onClick={() => {
        onFill(pw);
        toast('Filled in the generated password. Save or copy it too: without it, this stays locked.', {
          kind: 'ok',
        });
      }}
    >
      Fill
    </button>
  );
}
