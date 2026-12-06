"""sca — NextSAST v7.1 SCA (Software Composition Analysis) 패키지"""
from sca.sca_scanner import (
    SCAScanner,
    ScaResult,
    ScaComponent,
    ScaFinding,
    PythonScaParser,
    SyftWrapper,
    GrypeWrapper,
    TrivyWrapper,
    ScaCveMapper,
)

__all__ = [
    "SCAScanner",
    "ScaResult",
    "ScaComponent",
    "ScaFinding",
    "PythonScaParser",
    "SyftWrapper",
    "GrypeWrapper",
    "TrivyWrapper",
    "ScaCveMapper",
]
