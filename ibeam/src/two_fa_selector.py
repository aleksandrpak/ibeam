from typing import Optional

from ibeam.src.two_fa_handlers.notification_resend_handler import NotificationResendTwoFaHandler
from ibeam.src.two_fa_handlers.two_fa_handler import TwoFaHandler


def select(handler_name: Optional[str], outputs_dir: str) -> Optional[TwoFaHandler]:
    """Select an audited built-in 2FA handler; fail closed on unknown handlers."""
    if not handler_name:
        return None
    if handler_name == 'NOTIFICATION_RESEND':
        return NotificationResendTwoFaHandler(outputs_dir=outputs_dir)
    raise ValueError(
        f'Unsupported IBEAM_TWO_FA_HANDLER: {handler_name!r}; allowed values are empty/None or NOTIFICATION_RESEND'
    )
