# ACCEPTED EVIL: Python is not wanted in this repository.
# ESPHome loads an external component only from Python files
# (schema and code generation). There is no Bash or Go option.
# Keep this file minimal. Put no logic here that C++ can do.
# Do not add other Python files to this repository.

import esphome.codegen as cg
from esphome.components import text_sensor
import esphome.config_validation as cv
from esphome.const import ENTITY_CATEGORY_DIAGNOSTIC

from . import CONF_TANG_SERVER_ID, TangServerComponent

CONF_LAST_ERROR = "last_error"
CONF_LAST_METHOD = "last_method"
CONF_LAST_PATH = "last_path"
CONF_SIGNING_THUMBPRINT = "signing_thumbprint"

CONFIG_SCHEMA = cv.Schema(
    {
        cv.GenerateID(CONF_TANG_SERVER_ID): cv.use_id(TangServerComponent),
        cv.Optional(CONF_LAST_PATH): text_sensor.text_sensor_schema(
            entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
        ),
        cv.Optional(CONF_LAST_METHOD): text_sensor.text_sensor_schema(
            entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
        ),
        cv.Optional(CONF_LAST_ERROR): text_sensor.text_sensor_schema(
            entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
        ),
        cv.Optional(CONF_SIGNING_THUMBPRINT): text_sensor.text_sensor_schema(
            entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            icon="mdi:key-chain",
        ),
    }
)


async def to_code(config):
    parent = await cg.get_variable(config[CONF_TANG_SERVER_ID])

    for key in (
        CONF_LAST_PATH,
        CONF_LAST_METHOD,
        CONF_LAST_ERROR,
        CONF_SIGNING_THUMBPRINT,
    ):
        if conf := config.get(key):
            sens = await text_sensor.new_text_sensor(conf)
            cg.add(getattr(parent, f"set_{key}_text_sensor")(sens))
