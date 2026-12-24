import { PixelText } from '../../theme/PixelText';
import { SignInButton } from '../home/HomeTab';
import { Pickup } from './Pickup';

/** Direct play, signed out (PLAN §7.1): only the PacShare opener. No vault, no saves. */
export function PickupScreen({ fragment, onContinue }: { fragment: string | null; onContinue?: () => void }) {
  return (
    <div className="lock" id="pickup" style={{ display: 'grid' }}>
      <div className="lockcard glass" style={{ maxWidth: 560, textAlign: 'left' }}>
        <div className="locklogo" style={{ textAlign: 'center' }}>
          <PixelText text="PACCRYPT" px={4} color="url(#shine)" label={false} />
          <span className="sr">PacCrypt</span>
        </div>
        <Pickup initial={fragment} />
        <div className="row between wrap" style={{ marginTop: 14 }}>
          {onContinue ? (
            <button className="linkish" onClick={onContinue}>
              Continue to PacCrypt →
            </button>
          ) : (
            <span className="tiny dim">Nothing is saved. Close this tab to clear everything.</span>
          )}
          <SignInButton />
        </div>
      </div>
    </div>
  );
}
