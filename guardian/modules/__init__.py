# -*- coding: utf-8 -*-
"""Guardian protection modules registry."""

from guardian.modules.apache import ApacheSecurityModule
from guardian.modules.base import GuardianModule, ModuleResult
from guardian.modules.crypto import CryptoAgilityModule
from guardian.modules.php import PhpGuardianModule
from guardian.modules.wp_static import WordPressStaticModule

__all__ = [
    "GuardianModule",
    "ModuleResult",
    "PhpGuardianModule",
    "ApacheSecurityModule",
    "CryptoAgilityModule",
    "WordPressStaticModule",
]
