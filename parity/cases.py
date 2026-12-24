"""The fixed inputs, and what the reference does with each.

Every function named in ``GROUPS`` returns the cases of one vector file. Inputs are invented.
Answers follow the shapes the reference reads, with made-up readings and positions.
"""

from __future__ import annotations

import json
import sys
import typing
from dataclasses import asdict, fields, is_dataclass
from datetime import datetime, time
from typing import Any, Callable

from oracle import COUNTRY_CODE, NOW_MS, PASSWORD, PHONE, TOKEN, VIN, Harness

Cases = list[dict[str, Any]]

BASE = "https://gateway-mg-eu.soimt.com/api.app/v1/"


# ------------------------------------------------------------------------ crypto ------


def crypto(h: Harness) -> Cases:
    import httpx

    utils = h.module("crypto_utils")
    net = h.module("net.crypto")
    out: Cases = []

    texts = ["", "synthetic", PASSWORD, "x" * 200, "caf\u00e9 \U0001f697", VIN]
    for name, digest in (
        ("md5", lambda t: utils.md5_hex_digest(t, False)),
        ("sha1", utils.sha1_hex_digest),
        ("sha256", utils.sha256_hex_digest),
    ):
        out += [{"call": name, "text": t, "result": digest(t)} for t in texts]

    key, iv = utils.md5_hex_digest("key", False), utils.md5_hex_digest("iv", False)
    for text in ["a", "exactly 16 bytes", '{"key":"value"}', "caf\u00e9 \U0001f697" * 9]:
        sealed = utils.encrypt_aes_cbc_pkcs5_padding(text, key, iv)
        assert utils.decrypt_aes_cbc_pkcs5_padding(sealed, key, iv) == text
        out.append({"call": "aes", "text": text, "key": key, "iv": iv, "result": sealed})

    # The first three are the reference's own unit tests.
    for path, content, token, kind in [
        ("/api/v1/data", '{"key": "value"}', "dummy_token", "application/json"),
        ("", '{"key": "value"}', "dummy_token", "application/json"),
        ("/api/v1/data", "", "dummy_token", "application/json"),
        ("/vehicle/list", "", "", "application/json"),
        ("/oauth/token", "a=1&b=2", "", "application/x-www-form-urlencoded"),
        ("/vehicle/status?vin=ab&vehStatusReqType=2", "caf\u00e9", TOKEN, "application/json"),
    ]:
        given = {
            "request_path": path,
            "current_ts": "20230514123000",
            "tenant_id": "1234",
            "content_type": kind,
            "request_content": content,
            "user_token": token,
        }
        result = net.get_app_verification_string(**given)
        out.append({"call": "verification", **given, "result": result})

    moment = datetime.fromtimestamp(NOW_MS / 1000)
    requests = [
        ("vehicle/list", None, "", TOKEN),
        ("vehicle/list", None, "", ""),
        ("vehicle/control", "application/json", '{"vin":"abc","rvcParams":null}', TOKEN),
        ("vehicle/control", None, '  {"padded": true}\n', TOKEN),
        ("vehicle/control", "application/json", "   ", TOKEN),
        ("vehicle/control", "application/json; charset=latin-1", '{"a":1}', TOKEN),
        ("oauth/token", "application/x-www-form-urlencoded", "a=1&b=%2A", ""),
        ("vehicle/status?vin=ab&vehStatusReqType=2", None, "", TOKEN),
        ("message/status", "text/plain", "caf\u00e9", TOKEN),
        ("upload", "multipart/form-data; boundary=x", "left as it is", TOKEN),
    ]
    for path, kind, body, token in requests:
        headers = httpx.Headers({"Content-Type": kind} if kind else {})
        url = BASE + path
        sealed, sent = net.encrypt_request(
            original_request_url=url,
            original_request_headers=headers,
            original_request_content=body,
            request_timestamp=moment,
            base_uri=BASE,
            region="eu",
            tenant_id="459771",
            user_token=token,
        )
        sealed = sealed.decode() if isinstance(sealed, bytes) else sealed
        opened = None
        if "multipart" not in (kind or ""):
            opened = net.decrypt_request(
                original_request_url=url,
                original_request_headers=sent,
                original_request_content=sealed,
                base_uri=BASE,
            ).decode()
        out.append(
            {
                "call": "encrypt_request",
                "path": "/" + path,
                "content_type": kind,
                "text": body,
                "user_token": token,
                "body": sealed,
                "headers": [[k.decode(), v.decode()] for k, v in sent.raw],
                "opened": opened,
            }
        )

    for path, kind, body, token in [
        ("vehicle/list", "application/json", '{"code":0,"data":{"vinList":[]}}', TOKEN),
        ("oauth/token", None, ' {"code":0} ', ""),
        ("vehicle/list", "application/json", "", TOKEN),
        ("vehicle/list", "text/html", "caf\u00e9", TOKEN),
    ]:
        url = BASE + path
        sealed, sent = net.encrypt_response(
            original_request_url=url,
            original_response_headers=httpx.Headers({"Content-Type": kind} if kind else {}),
            original_response_content=body,
            response_timestamp_ms=NOW_MS,
            base_uri=BASE,
            tenant_id="459771",
            user_token=token,
        )
        sealed = sealed.decode() if isinstance(sealed, bytes) else sealed
        opened, _ = net.decrypt_response(
            original_response_content=sealed,
            original_response_headers=httpx.Headers(sent),
            original_response_charset="utf-8",
        )
        out.append(
            {
                "call": "encrypt_response",
                "path": "/" + path,
                "content_type": kind,
                "text": body,
                "user_token": token,
                "body": sealed,
                "headers": [[k.decode(), v.decode()] for k, v in sent.raw],
                "opened": opened.decode(),
            }
        )

    # An answer with no sealing headers is passed on as it stands, without its outer spaces.
    opened, _ = net.decrypt_response(
        original_response_content=' {"code":0} ',
        original_response_headers=httpx.Headers({}),
        original_response_charset="utf-8",
    )
    out.append({"call": "decrypt_plain", "text": ' {"code":0} ', "opened": opened.decode()})
    return out


# ----------------------------------------------------------------------- regions ------


def regions(h: Harness) -> Cases:
    out = []
    for name in ("eu", "au", "tr", "br", "maxus_eu"):
        made = h.configuration(name)
        out.append(
            {
                "call": "region",
                "region": name,
                "base_uri": made.base_uri,
                "tenant_id": made.tenant_id,
                "region_code": made.region,
                "device_app_id": made.device_app_id,
            }
        )
    return out


# ---------------------------------------------------------------------- requests ------


def _login(h: Harness, region: str, **kwargs: Any) -> dict[str, Any]:
    h.answer = lambda r: h.reply(
        r, {"code": 0, "data": {"access_token": TOKEN, "expires_in": 3600}}
    )
    client = h.client(region, token="", **kwargs)
    return h.record(client.login)


def requests(h: Harness) -> Cases:
    out: Cases = []
    for region in ("eu", "au", "tr", "br", "maxus_eu"):
        sent = _login(h, region)
        out.append({"call": "login_email", "region": region, "signed_in": False, **sent})
    phone = {"username": PHONE, "username_is_email": False, "phone_country_code": COUNTRY_CODE}
    for region in ("eu", "maxus_eu"):
        sent = _login(h, region, **phone)
        out.append({"call": "login_phone", "region": region, "signed_in": False, **sent})

    h.answer = lambda r: h.reply(r, {"code": 0, "data": {}})
    charging = h.module("api.vehicle_charging")
    alarm = h.module("api.vehicle.alarm").AlarmType
    until = charging.ScheduledChargingMode
    calls: list[tuple[str, Any, Callable[[Any], Any]]] = [
        ("vehicle_list", None, lambda a: a.vehicle_list()),
        ("vehicle_status", None, lambda a: a.get_vehicle_status(VIN)),
        ("vehicle_status_cached", None, lambda a: a.get_vehicle_status_cached(VIN)),
        ("charging_status", None, lambda a: a.get_vehicle_charging_status(VIN)),
        ("charging_mgmt_data", None, lambda a: a.get_vehicle_charging_management_data(VIN)),
        ("battery_heating_schedule", None, lambda a: a.get_vehicle_battery_heating_schedule(VIN)),
        (
            "set_battery_heating_schedule",
            {"start_ms": NOW_MS},
            lambda a: a.send_vehicle_battery_heating_schedule(
                VIN, charging.ScheduledBatteryHeatingRequest(startTime=NOW_MS, status=1)
            ),
        ),
        (
            "set_battery_heating_schedule",
            {"start_ms": None},
            lambda a: a.disable_schedule_battery_heating(VIN),
        ),
        ("alarm_switches", None, lambda a: a.get_alarm_switch(VIN)),
        (
            "set_alarm_switches",
            {"on": ["vehicle_fault", "geofence", "vehicle_start"]},
            lambda a: a.set_alarm_switches(
                [
                    alarm.ALARM_TYPE_VEHICLE_FAULT,
                    alarm.ALARM_TYPE_GEOFENCE,
                    alarm.ALARM_TYPE_VEHICLE_START,
                ],
                VIN,
            ),
        ),
        ("set_alarm_switches", {"on": []}, lambda a: a.set_alarm_switches([], VIN)),
        ("user_timezone", None, lambda a: a.get_user_timezone()),
        ("unread_count", None, lambda a: a.get_unread_messages_count()),
        (
            "message_list",
            {"group": "ALARM", "page": 1, "size": 20},
            lambda a: a.get_alarm_list(page_num=1, page_size=20),
        ),
        (
            "message_list",
            {"group": "COMMAND", "page": 2, "size": 5},
            lambda a: a.get_command_list(page_num=2, page_size=5),
        ),
        (
            "message_list",
            {"group": "NEWS", "page": 1, "size": 1},
            lambda a: a.get_news_list(page_num=1, page_size=1),
        ),
        ("message_status", {"action": "DELETE_ALARM"}, lambda a: a.delete_all_alarms()),
        ("message_status", {"action": "DELETE_COMMAND"}, lambda a: a.delete_all_commands()),
        ("message_status", {"action": "DELETE_NEWS"}, lambda a: a.delete_all_news()),
        (
            "message_status",
            {"action": "READ", "id": "synthetic-1"},
            lambda a: a.read_message(message_id="synthetic-1"),
        ),
        (
            "message_status",
            {"action": "DELETE", "id": 1234567},
            lambda a: a.delete_message(message_id=1234567),
        ),
        *[
            (
                "charging_reservation",
                {"start": "22:05", "end": "06:30", "mode": mode.name},
                lambda a, mode=mode: a.set_schedule_charging(
                    VIN, start_time=time(22, 5), end_time=time(6, 30), mode=mode
                ),
            )
            for mode in (until.UNTIL_CONFIGURED_TIME, until.DISABLED, until.UNTIL_CONFIGURED_SOC)
        ],
        ("read_charging_settings", None, lambda a: a.get_vehicle_charging_settings(VIN)),
    ]
    for region in ("eu", "maxus_eu"):
        client = h.client(region)
        for name, args, call in calls:
            sent = h.record(lambda: call(client))
            out.append({"call": name, "args": args, "region": region, "signed_in": True, **sent})
    return out


# ---------------------------------------------------------------------- commands ------


def commands(h: Harness) -> Cases:
    """Each command of opensaic beside the call of the reference that does the same.

    ``series`` is the car it is sent to: which call fits depends on the car. The pairing is
    mg-saic-ha's (see the profiles). The bytes are the reference's.
    """
    seats = h.module("api.vehicle.climate").HeatedSeat
    windows = h.module("api.vehicle.windows").DoorWindowsAction
    tailgate = h.module("api.vehicle.locks").TailgateAction
    charging = h.module("api.vehicle_charging")
    soc, limit = charging.TargetBatteryCode, charging.ChargeCurrentLimitCode

    def climate(fan: int, index: int, ac: bool | None = True) -> Any:
        return lambda a: a.control_climate(VIN, fan_speed=fan, ac_on=ac, temperature_idx=index)

    plain: list[tuple[Any, Any]] = [
        ("LockDoors", lambda a: a.lock_vehicle(VIN)),
        ("UnlockDoors", lambda a: a.unlock_vehicle(VIN)),
        ("OpenTailgateLatch", lambda a: a.open_tailgate(VIN)),
        ("FindCar", lambda a: a.control_find_my_car(VIN)),
        ({"Sunroof": "Open"}, lambda a: a.control_sunroof(VIN, should_open=True)),
        ({"Sunroof": "Close"}, lambda a: a.control_sunroof(VIN, should_open=False)),
        ("ClimateOff", lambda a: a.stop_ac(VIN)),
        ("FrontDefrost", lambda a: a.start_front_defrost(VIN)),
        ({"RearWindowHeat": True}, lambda a: a.control_rear_window_heat(VIN, enable=True)),
        ({"RearWindowHeat": False}, lambda a: a.control_rear_window_heat(VIN, enable=False)),
        (
            {"HeatedSteeringWheel": True},
            lambda a: a.control_heated_steering_wheel(VIN, enable=True),
        ),
        (
            {"HeatedSteeringWheel": False},
            lambda a: a.control_heated_steering_wheel(VIN, enable=False),
        ),
        ({"Charging": True}, lambda a: a.control_charging(VIN, stop_charging=False)),
        ({"Charging": False}, lambda a: a.control_charging(VIN, stop_charging=True)),
        (
            {"ChargingPortLock": True},
            lambda a: a.control_charging_port_lock(VIN, unlock=False),
        ),
        (
            {"ChargingPortLock": False},
            lambda a: a.control_charging_port_lock(VIN, unlock=True),
        ),
        ({"BatteryHeating": True}, lambda a: a.control_battery_heating(VIN, enable=True)),
        ({"BatteryHeating": False}, lambda a: a.control_battery_heating(VIN, enable=False)),
    ]
    for action in windows:
        plain.append(
            (
                {"Windows": action.name.capitalize()},
                lambda a, action=action: a.control_door_windows(VIN, action=action),
            )
        )
    for seat, name in ((seats.FRONT_LEFT, "FrontLeft"), (seats.FRONT_RIGHT, "FrontRight")):
        for level in range(4):
            plain.append(
                (
                    {"HeatedSeat": {"seat": name, "level": level}},
                    lambda a, seat=seat, level=level: a.control_heated_seat(
                        VIN, seat=seat, level=level
                    ),
                )
            )
    for percent in range(40, 101, 10):
        target = soc.from_percentage(percent)
        plain.append(
            (
                {"SetTargetSoc": percent},
                lambda a, target=target: a.set_target_battery_soc(VIN, target),
            )
        )
    for amps in ("6A", "8A", "16A", "Max"):
        code = limit.to_code(amps)
        plain.append(
            (
                {"SetChargeCurrentLimit": {"limit": amps, "held_soc": 80}},
                lambda a, code=code: a.set_target_battery_soc(VIN, soc.P_80, code),
            )
        )
    listed = [(command, "EH32 S", call) for command, call in plain]

    for action, name in ((tailgate.OPEN, "Open"), (tailgate.CLOSE, "Close")):
        listed.append(
            (
                {"PowerTailgate": name},
                "MIS3E S",
                lambda a, action=action: a.control_tailgate(VIN, action=action),
            )
        )
    for seat, name in ((seats.REAR_LEFT, "RearLeft"), (seats.REAR_RIGHT, "RearRight")):
        for level in (0, 3):
            listed.append(
                (
                    {"HeatedSeat": {"seat": name, "level": level}},
                    "MIS3E S",
                    lambda a, seat=seat, level=level: a.control_heated_seat(
                        VIN, seat=seat, level=level
                    ),
                )
            )
    # (car, degrees, the call). The last argument is the A/C flag; None leaves it out.
    for series, degrees, call in [
        ("an unknown car", 16, climate(2, 2)),
        ("an unknown car", 22, climate(2, 8)),
        ("an unknown car", 28, climate(2, 14)),
        ("EH32 S", 17, climate(2, 3)),
        ("EH32 S", 33, climate(2, 19)),
        ("S12L", 20, climate(2, 6)),
        ("EC32 S", 22, climate(3, 8)),
        ("AS33P S", 30, climate(2, 16)),
        ("IS31P L", 22, climate(2, 8)),
        ("AH4EM", 20, lambda a: a.start_ac(VIN, temperature_idx=6)),
        ("P12L", 21, lambda a: a.start_ac(VIN, temperature_idx=7)),
        ("EP21", 28, lambda a: a.start_ac(VIN, temperature_idx=14)),
        ("ZP22", 30, lambda a: a.start_ac(VIN, temperature_idx=16)),
        ("ZS32", 17, lambda a: a.start_ac(VIN, temperature_idx=1)),
        ("ZS32", 18, lambda a: a.start_ac(VIN, temperature_idx=4)),
        ("ZS32", 33, lambda a: a.start_ac(VIN, temperature_idx=19)),
        ("MIS3E S", 16, lambda a: a.start_ac(VIN, temperature_idx=1)),
        ("MIS3E S", 22, lambda a: a.start_ac(VIN, temperature_idx=8)),
        ("MIS3E S", 30, lambda a: a.start_ac(VIN, temperature_idx=19)),
        ("MZS3E S", 29, climate(2, 16)),
    ]:
        listed.append(({"ClimateOn": degrees}, series, call))
    listed.append(("FrontDefrost", "MIS3E S", climate(5, 8, ac=False)))

    h.answer = lambda r: h.reply(r, {"code": 0, "data": {}})
    client = h.client()
    net = h.module("net.crypto")
    out: Cases = []
    for command, series, call in listed:
        sent = h.record(lambda: call(client))
        plain_body = net.decrypt_request(
            original_request_url=sent["url"],
            original_request_headers=__import__("httpx").Headers(sent["headers"]),
            original_request_content=sent["body"],
            base_uri=BASE,
        ).decode()
        out.append(
            {"call": "command", "command": command, "series": series, "plain": plain_body, **sent}
        )
    return out


# --------------------------------------------------------------------- responses ------


LIVE = {
    "basicVehicleStatus": {"lockStatus": 1, "extendedData1": 64, "mileage": 123450},
    "extendedVehicleStatus": {"alertDataSum": []},
    "gpsPosition": {"gpsStatus": 3, "wayPoint": {"position": {"latitude": 1, "longitude": 2}}},
    "statusTime": 1798099500,
}


def responses(h: Harness) -> Cases:
    """What the reference makes of each answer, or run of answers, to one call.

    Each script is a list of answers: ``(body, status, headers, encrypted)``. The recorded
    outcome is the decoded data, or the exception's kind, code and message.
    """
    wait = {"event-id": "7001"}
    ok = {"code": 0, "message": "success", "data": LIVE}
    pending = {"code": 0, "message": "success"}
    asleep = {
        "code": 4,
        "message": "The remote control instruction failed, please try again later.",
    }
    scripts: list[tuple[str, str, list[tuple[Any, int, dict[str, str], bool]]]] = [
        ("at once", "status", [(ok, 200, {}, True)]),
        ("not sealed", "status", [(ok, 200, {}, False)]),
        ("after one poll", "status", [(pending, 200, wait, True), (ok, 200, {}, True)]),
        (
            "a new event id each time",
            "status",
            [
                (pending, 200, wait, True),
                (pending, 200, {"event-id": "7002"}, True),
                (pending, 200, {"Event-Id": "7003"}, True),
                (ok, 200, {}, True),
            ],
        ),
        (
            "an error while polling is asked again",
            "status",
            [(pending, 200, wait, True), (asleep, 200, {}, True), (ok, 200, {}, True)],
        ),
        ("data with an event id", "status", [(ok, 200, wait, True)]),
        ("asleep at once", "status", [(asleep, 200, {}, True)]),
        ("no data", "status", [(pending, 200, {}, True)]),
        ("no data, optional", "optional", [(pending, 200, {}, True)]),
        ("no data, none wanted", "no_result", [(pending, 200, {}, True)]),
        ("no code", "status", [({"message": "odd"}, 200, {}, True)]),
        ("not json", "status", [("<html>synthetic</html>", 200, {}, False)]),
        ("not json, bad gateway", "status", [("<html>synthetic</html>", 502, {}, False)]),
        ("empty, unavailable", "status", [("", 503, {}, False)]),
        ("json error status", "status", [({"code": 6, "message": "x"}, 500, {}, False)]),
        ("not json, 401", "status", [("denied", 401, {}, False)]),
        ("not json, 403", "status", [("denied", 403, {}, False)]),
        ("json, 401 status", "status", [({"code": 0, "data": LIVE}, 401, {}, False)]),
        (
            "signed out while polling",
            "status",
            [(pending, 200, wait, True), ({"code": 401, "message": "x"}, 200, {}, True)],
        ),
        (
            "refused while polling",
            "status",
            [(pending, 200, wait, True), ({"code": 7, "message": "x"}, 200, {}, True)],
        ),
    ]
    for code, message in [
        (2, "synthetic two"),
        (3, "synthetic three"),
        (4, asleep["message"]),
        (6, "Service not available"),
        (7, "synthetic seven"),
        (8, "Vehicle not locked."),
        (8, "Too many commands, start the vehicle with the key"),
        (401, "token expired"),
        (403, "forbidden"),
        (999, "synthetic"),
    ]:
        body = {"code": code, "message": message}
        scripts.append((f"code {code}", "status", [(body, 200, {}, True)]))
        if code in (2, 401, 8):
            # A code 8 that names an event is asked about again. The other two end the call.
            script = [(body, 200, wait, True), *([(ok, 200, {}, True)] if code == 8 else [])]
            scripts.append((f"code {code} and an event", "status", script))

    errors = h.module("exceptions")
    out: Cases = []
    for name, kind, script in scripts:
        answers: list[Any] = []

        def answer(request: Any) -> Any:
            body, status, headers, sealed = script[len(answers)]
            made = h.reply(request, body, status=status, headers=headers, encrypted=sealed)
            answers.append(
                {
                    "status": made.status_code,
                    "headers": [[k.decode(), v.decode()] for k, v in made.headers.raw],
                    "body": made.content.decode(),
                }
            )
            return made

        h.answer = answer
        h.clock.reset()
        h.take()
        client = h.client()
        call = {
            "status": lambda: client.get_vehicle_status(VIN),
            "optional": lambda: client.get_alarm_list(page_num=1, page_size=1),
            "no_result": lambda: client.delete_all_alarms(),
        }[kind]
        case: dict[str, Any] = {"call": kind, "name": name}
        try:
            result = h.run(call())
            case["outcome"] = {"data": None if result is None else asdict(result)}
        except errors.SaicApiException as e:
            case["outcome"] = {
                "error": type(e).__name__,
                "code": None if e.return_code is None else int(e.return_code),
                "message": e.saic_message,
                "unreachable": e.is_vehicle_unreachable,
                "not_locked": e.is_vehicle_not_locked,
                "logged_out": e.is_logged_out,
            }
        case["event_ids"] = [
            dict((k.lower(), v) for k, v in sent["headers"]).get("event-id") for sent in h.take()
        ]
        case["waited"] = h.clock.waited
        case["answers"] = answers
        out.append(case)
    return out


# ------------------------------------------------------------------------ models ------


MGMT = {
    "chrgMgmtData": {
        "bmsChrgSts": 1,
        "bmsPackVol": 1649,
        "bmsPackCrnt": 19915,
        "bmsPackCrntV": 0,
        "bmsPackSOCDsp": 786,
        "bmsChrgSpRsn": 0,
        "bmsEstdElecRng": 358,
        "bmsPTCHeatResp": 0,
        "bmsPTCHeatReqDspCmd": 2,
        "chrgngRmnngTime": 29,
        "chrgngRmnngTimeV": 0,
        "ccuOnbdChrgrPlugOn": 4,
        "ccuEleccLckCtrlDspCmd": 1,
        "bmsAltngChrgCrntDspCmd": 4,
        "bmsOnBdChrgTrgtSOCDspCmd": 5,
        "imcuVehElecRng": 330,
        "imcuVehElecRngV": 0,
        "somethingNew": 7,
    },
    "rvsChargeStatus": {
        "chargingDuration": 1200,
        "chargingGunState": 1,
        "fuelRangeElec": 3300,
        "mileage": 123450,
        "realtimePower": 505,
        "totalBatteryCapacity": 725,
        "extendedData3": "synthetic",
    },
}


def models(h: Harness) -> Cases:
    import dacite

    charging = h.module("api.vehicle_charging.schema")
    vehicle = h.module("api.vehicle")
    common = h.module("api.schema")
    out: Cases = []

    def name(value: Any) -> Any:
        return None if value is None else value.name

    def variant(**changes: Any) -> dict[str, Any]:
        merged = {**MGMT["chrgMgmtData"], **changes}
        return {"chrgMgmtData": {k: v for k, v in merged.items() if v != "absent"}}

    payloads = [
        MGMT,
        {},
        {"chrgMgmtData": {}},
        *[variant(bmsChrgSts=n) for n in (*range(0, 15), 99)],
        *[variant(bmsOnBdChrgTrgtSOCDspCmd=n) for n in range(0, 9)],
        *[variant(bmsAltngChrgCrntDspCmd=n) for n in range(0, 6)],
        *[variant(bmsPTCHeatResp=n) for n in range(0, 9)],
        *[variant(bmsChrgSpRsn=n) for n in range(0, 7)],
        *[variant(bmsPackCrnt=n) for n in (0, 20000, 24000, 65535, "absent")],
        variant(bmsPackVol="absent"),
        variant(bmsPTCHeatReqDspCmd=1, ccuEleccLckCtrlDspCmd=2),
    ]
    for payload in payloads:
        read = dacite.from_dict(charging.ChrgMgmtDataResp, payload).chrgMgmtData
        out.append(
            {
                "call": "charging",
                "data": payload,
                "result": None
                if read is None
                else {
                    "current": read.decoded_current,
                    "voltage": read.decoded_voltage,
                    "power": read.decoded_power,
                    "target_soc": name(read.charge_target_soc),
                    "current_limit": name(read.charge_current_limit),
                    "battery_heating": read.is_battery_heating,
                    "port_locked": read.charging_port_locked,
                    "charging": read.is_bms_charging,
                    "status": name(read.bms_charging_status),
                    "stop_reason": name(read.charging_stop_reason),
                    "heating_stop_reason": name(read.heating_stop_reason),
                },
            }
        )

    for basic in [
        {},
        {"engineStatus": 0},
        {"engineStatus": 1},
        {"engineStatus": 1, "handBrake": 1},
        {"engineStatus": 0, "handBrake": 0},
    ]:
        read = dacite.from_dict(vehicle.BasicVehicleStatus, basic)
        result = {"parked": read.is_parked, "running": read.is_engine_running}
        out.append({"call": "basic", "data": basic, "result": result})

    for status in (None, 0, 1, 2, 3, 4):
        read = dacite.from_dict(common.GpsPosition, {"gpsStatus": status})
        out.append({"call": "gps", "data": status, "result": name(read.gps_status_decoded)})

    for req_type, status in [("Bg==", "AQ=="), (6, 1), (0, 3), (None, None), ("AAAG", 65535)]:
        payload = {"rvcReqType": req_type, "rvcReqSts": status}
        read = dacite.from_dict(vehicle.VehicleControlResp, payload)
        decoded = [read.rvc_req_type_decoded, read.rvc_req_sts_decoded]
        result = [None if b is None else b.hex() for b in decoded]
        out.append({"call": "control", "data": payload, "result": result})

    for payload in [
        {},
        {"rvcReqSts": 3, "bmsOnBdChrgTrgtSOCDspCmd": 7, "bmsAltngChrgCrntDspCmd": 4},
        {"rvcReqSts": "Aw==", "bmsOnBdChrgTrgtSOCDspCmd": 1, "bmsAltngChrgCrntDspCmd": 0},
        {"bmsOnBdChrgTrgtSOCDspCmd": 42, "bmsAltngChrgCrntDspCmd": 42},
    ]:
        read = dacite.from_dict(charging.ChargingSettingResp, payload)
        decoded = read.rvc_req_sts_decoded
        result = {
            "status": None if decoded is None else decoded.hex(),
            "target_soc": name(read.charge_target_soc),
            "current_limit": name(read.charge_current_limit),
        }
        out.append({"call": "setting", "data": payload, "result": result})

    for payload in [{}, {"status": 1, "startTime": NOW_MS}, {"status": 0, "startTime": 0}]:
        read = dacite.from_dict(charging.ScheduledBatteryHeatingResp, payload)
        out.append({"call": "heating", "data": payload, "result": read.is_enabled})

    # Every field of every reply, each with a value of its own.
    alarm = h.module("api.vehicle.alarm.schema")
    message = h.module("api.message.schema")
    user = h.module("api.user.schema")
    for kind in (
        vehicle.VehicleListResp,
        vehicle.VehicleStatusResp,
        vehicle.VehicleStatusCacheResp,
        vehicle.VehicleControlResp,
        charging.ChrgMgmtDataResp,
        charging.ChargeStatusResp,
        charging.ChargingControlResp,
        charging.ChargingSettingResp,
        charging.ScheduledChargingResp,
        charging.ChrgPtcHeatResp,
        charging.ScheduledBatteryHeatingResp,
        alarm.AlarmSwitchResp,
        message.MessageResp,
        user.UserTimezoneResp,
        common.LoginResp,
    ):
        data = _filled(kind, [0])
        out.append(
            {
                "call": "schema",
                "name": kind.__name__,
                "data": data,
                "result": asdict(dacite.from_dict(kind, data)),
            }
        )
    return json.loads(json.dumps(out))


def _filled(kind: Any, count: list[int]) -> Any:
    """A value for a type of the reference: a different one in every field."""
    # The schemas import some of their types inside the class body.
    names = {**vars(sys.modules[kind.__module__]), **vars(kind)}
    hints = typing.get_type_hints(kind, names, names)

    def value(hint: Any) -> Any:
        if typing.get_origin(hint) is list:
            return [value(typing.get_args(hint)[0])]
        if options := typing.get_args(hint):
            return value(options[0])
        if is_dataclass(hint):
            return _filled(hint, count)
        count[0] += 1
        if hint is bool:
            return count[0] % 2 == 0
        return f"synthetic-{count[0]}" if hint is str else count[0]

    return {f.name: value(hints[f.name]) for f in fields(kind)}


GROUPS: dict[str, Callable[[Harness], Cases]] = {
    "crypto": crypto,
    "regions": regions,
    "requests": requests,
    "commands": commands,
    "responses": responses,
    "models": models,
}
