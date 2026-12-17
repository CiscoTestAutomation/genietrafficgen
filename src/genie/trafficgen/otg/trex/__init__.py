"""TRex Stateless backend for the Genie OTG plugin."""

from genie import abstract

abstract.declare_token(platform='trex')

from .implementation import TrexOtg as TrafficGen  # noqa: E402,F401
