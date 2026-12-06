from ibeam.src.var import UNDEFINED


class Config:
    """Validated runtime configuration backed solely by environment defaults/variables."""

    def __init__(self, env_variables):
        self._all_variables = env_variables.copy()

    def __getattr__(self, key):
        try:
            value = self._all_variables[key]
        except KeyError as exc:
            raise AttributeError(
                f'{key} is not a valid config key. Existing keys: {sorted(self._all_variables.keys())}'
            ) from exc

        if value is UNDEFINED:
            raise ValueError(
                f'Variable "IBEAM_{key}" is undefined. Fix by setting "IBEAM_{key}" environment variable.'
            )
        return value

    @property
    def all_variables(self):
        return self._all_variables.copy()
