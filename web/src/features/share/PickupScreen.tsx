import { AppBrand } from '../../app/TopBar';
import { SmsToasts } from '../../components/rui/effects';
import { useToasts } from '../../state/toasts';
import { PixelText } from '../../theme/PixelText';
import { SignInButton } from '../../account/SignInButton';
import { Pickup } from './Pickup';

/** Direct play, signed out (PLAN §7.1): only the PacShare opener. No vault, no saves. */
export function PickupScreen({ fragment, onContinue }: { fragment: string | null; onContinue?: () => void }) {
  const toasts = useToasts((s) => s.toasts);
  return (
    <>
      <div className="shell pickuppage" id="pickup">
        <header className="top">
          <AppBrand />
        </header>
        <main className="sec on">
          <div className="sechead">
            <h2>
              <PixelText text="PICKUP" px={5} />
            </h2>
            <p>
              {fragment
                ? 'Someone sent you something private. It opens here, in your browser, and nothing is uploaded or saved.'
                : 'Open something private that was sent to you. It opens here, in your browser, and nothing is uploaded or saved.'}
            </p>
          </div>
          <div className="glass card y">
            <Pickup initial={fragment} />
          </div>
          <div className="row between wrap pickfoot">
            {onContinue ? (
              <button className="linkish" onClick={onContinue}>
                Continue to PacCrypt →
              </button>
            ) : (
              <span className="tiny dim">Close this tab to clear everything.</span>
            )}
            <SignInButton />
          </div>
        </main>
      </div>
      <SmsToasts toasts={toasts} />
    </>
  );
}
