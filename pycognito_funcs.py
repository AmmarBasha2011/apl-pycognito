"""مولّد تلقائياً — مكتبة pycognito لـ APL.

مكتبة pycognito للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية pycognito، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

PYCOGNITO_FUNCS = {
    "بيكوجنيتو_اوس_سرب_اوسرب": "pycognito.aws_srp.AWSSRP",
    "بيكوجنيتو_اوس_سرب_اوسرب_اوثينتيكات_وسير": "pycognito.aws_srp.AWSSRP.authenticate_user",
    "بيكوجنيتو_اوس_سرب_اوسرب_بروسيس_تشالينج": "pycognito.aws_srp.AWSSRP.process_challenge",
    "بيكوجنيتو_اوس_سرب_اوسرب_بروسيس_ديفيك_تشالينج": "pycognito.aws_srp.AWSSRP.process_device_challenge",
    "بيكوجنيتو_اوس_سرب_اوسرب_جلب_اوث_بارامس": "pycognito.aws_srp.AWSSRP.get_auth_params",
    "بيكوجنيتو_اوس_سرب_اوسرب_جلب_باسورد_اوثينتيكاتيون_مفتاح": "pycognito.aws_srp.AWSSRP.get_password_authentication_key",
    "بيكوجنيتو_اوس_سرب_اوسرب_جلب_ديفيك_اوثينتيكاتيون_مفتاح": "pycognito.aws_srp.AWSSRP.get_device_authentication_key",
    "بيكوجنيتو_اوس_سرب_اوسرب_جلب_سيكريت_هاش": "pycognito.aws_srp.AWSSRP.get_secret_hash",
    "بيكوجنيتو_اوس_سرب_اوسرب_جلب_كوجنيتو_فورماتيد_تيميستامب": "pycognito.aws_srp.AWSSRP.get_cognito_formatted_timestamp",
    "بيكوجنيتو_اوس_سرب_اوسرب_جينيرات_عشوائي_سمال_ا": "pycognito.aws_srp.AWSSRP.generate_random_small_a",
    "بيكوجنيتو_اوس_سرب_اوسرب_حدّث_ديفيك_ستاتوس": "pycognito.aws_srp.AWSSRP.update_device_status",
    "بيكوجنيتو_اوس_سرب_اوسرب_ضبط_جديد_باسورد_تشالينج": "pycognito.aws_srp.AWSSRP.set_new_password_challenge",
    "بيكوجنيتو_اوس_سرب_اوسرب_فورجيت_ديفيك": "pycognito.aws_srp.AWSSRP.forget_device",
    "بيكوجنيتو_اوس_سرب_اوسرب_كالكولات_ا": "pycognito.aws_srp.AWSSRP.calculate_a",
    "بيكوجنيتو_اوس_سرب_اوسرب_كونفيرم_ديفيك": "pycognito.aws_srp.AWSSRP.confirm_device",
    "بيكوجنيتو_اوس_سرب_جلب_عشوائي": "pycognito.aws_srp.get_random",
    "بيكوجنيتو_اوس_سرب_جينيرات_هاش_ديفيك": "pycognito.aws_srp.generate_hash_device",
    "بيكوجنيتو_اوس_سرب_حشو_هيكس": "pycognito.aws_srp.pad_hex",
    "بيكوجنيتو_اوس_سرب_كالكولات_و": "pycognito.aws_srp.calculate_u",
    "بيكوجنيتو_اوس_سرب_كومبوت_هكدف": "pycognito.aws_srp.compute_hkdf",
    "بيكوجنيتو_اوس_سرب_لونج_إلى_هيكس": "pycognito.aws_srp.long_to_hex",
    "بيكوجنيتو_اوس_سرب_هاش_شا_256": "pycognito.aws_srp.hash_sha256",
    "بيكوجنيتو_اوس_سرب_هيكس_إلى_لونج": "pycognito.aws_srp.hex_to_long",
    "بيكوجنيتو_اوس_سرب_هيكس_هاش": "pycognito.aws_srp.hex_hash",
    "بيكوجنيتو_جمّع_وبج": "pycognito.GroupObj",
    "بيكوجنيتو_سناك_إلى_كاميل": "pycognito.snake_to_camel",
    "بيكوجنيتو_قاموس_إلى_كوجنيتو": "pycognito.dict_to_cognito",
    "بيكوجنيتو_كاميل_إلى_سناك": "pycognito.camel_to_snake",
    "بيكوجنيتو_كوجنيتو": "pycognito.Cognito",
    "بيكوجنيتو_كوجنيتو_أضف_كوستوم_اتريبوتيس": "pycognito.Cognito.add_custom_attributes",
    "بيكوجنيتو_كوجنيتو_إلى_قاموس": "pycognito.cognito_to_dict",
    "بيكوجنيتو_كوجنيتو_احذف_وسير": "pycognito.Cognito.delete_user",
    "بيكوجنيتو_كوجنيتو_ادمين_أضف_وسير_إلى_جمّع": "pycognito.Cognito.admin_add_user_to_group",
    "بيكوجنيتو_كوجنيتو_ادمين_إنشاء_وسير": "pycognito.Cognito.admin_create_user",
    "بيكوجنيتو_كوجنيتو_ادمين_إنشاء_يدينتيتي_بروفيدير": "pycognito.Cognito.admin_create_identity_provider",
    "بيكوجنيتو_كوجنيتو_ادمين_احذف_وسير": "pycognito.Cognito.admin_delete_user",
    "بيكوجنيتو_كوجنيتو_ادمين_احذف_وسير_فروم_جمّع": "pycognito.Cognito.admin_remove_user_from_group",
    "بيكوجنيتو_كوجنيتو_ادمين_اوثينتيكات": "pycognito.Cognito.admin_authenticate",
    "بيكوجنيتو_كوجنيتو_ادمين_جلب_وسير": "pycognito.Cognito.admin_get_user",
    "بيكوجنيتو_كوجنيتو_ادمين_حدّث_بروفيل": "pycognito.Cognito.admin_update_profile",
    "بيكوجنيتو_كوجنيتو_ادمين_حدّث_وسير_بول_كلينت": "pycognito.Cognito.admin_update_user_pool_client",
    "بيكوجنيتو_كوجنيتو_ادمين_حدّث_يدينتيتي_بروفيدير": "pycognito.Cognito.admin_update_identity_provider",
    "بيكوجنيتو_كوجنيتو_ادمين_ديسابل_وسير": "pycognito.Cognito.admin_disable_user",
    "بيكوجنيتو_كوجنيتو_ادمين_ديسكريب_يدينتيتي_بروفيدير": "pycognito.Cognito.admin_describe_identity_provider",
    "بيكوجنيتو_كوجنيتو_ادمين_ريسيت_باسورد": "pycognito.Cognito.admin_reset_password",
    "بيكوجنيتو_كوجنيتو_ادمين_قائمة_جراوبس_فور_وسير": "pycognito.Cognito.admin_list_groups_for_user",
    "بيكوجنيتو_كوجنيتو_ادمين_كونفيرم_سيجن_وب": "pycognito.Cognito.admin_confirm_sign_up",
    "بيكوجنيتو_كوجنيتو_ادمين_ينابل_وسير": "pycognito.Cognito.admin_enable_user",
    "بيكوجنيتو_كوجنيتو_اسوسيات_سوفتوار_توكين": "pycognito.Cognito.associate_software_token",
    "بيكوجنيتو_كوجنيتو_اوثينتيكات": "pycognito.Cognito.authenticate",
    "بيكوجنيتو_كوجنيتو_تشانج_باسورد": "pycognito.Cognito.change_password",
    "بيكوجنيتو_كوجنيتو_تشيك_توكين": "pycognito.Cognito.check_token",
    "بيكوجنيتو_كوجنيتو_جديد_باسورد_تشالينج": "pycognito.Cognito.new_password_challenge",
    "بيكوجنيتو_كوجنيتو_جلب_جراوبس": "pycognito.Cognito.get_groups",
    "بيكوجنيتو_كوجنيتو_جلب_جمّع": "pycognito.Cognito.get_group",
    "بيكوجنيتو_كوجنيتو_جلب_جمّع_وبج": "pycognito.Cognito.get_group_obj",
    "بيكوجنيتو_كوجنيتو_جلب_مفاتيح": "pycognito.Cognito.get_keys",
    "بيكوجنيتو_كوجنيتو_جلب_مفتاح": "pycognito.Cognito.get_key",
    "بيكوجنيتو_كوجنيتو_جلب_وسير": "pycognito.Cognito.get_user",
    "بيكوجنيتو_كوجنيتو_جلب_وسير_وبج": "pycognito.Cognito.get_user_obj",
    "بيكوجنيتو_كوجنيتو_جلب_وسيرس": "pycognito.Cognito.get_users",
    "بيكوجنيتو_كوجنيتو_حدّث_بروفيل": "pycognito.Cognito.update_profile",
    "بيكوجنيتو_كوجنيتو_ديسكريب_وسير_بول_كلينت": "pycognito.Cognito.describe_user_pool_client",
    "بيكوجنيتو_كوجنيتو_ريجيستير": "pycognito.Cognito.register",
    "بيكوجنيتو_كوجنيتو_ريسبوند_إلى_سمس_مفا_تشالينج": "pycognito.Cognito.respond_to_sms_mfa_challenge",
    "بيكوجنيتو_كوجنيتو_ريسبوند_إلى_سوفتوار_توكين_مفا_تشالينج": "pycognito.Cognito.respond_to_software_token_mfa_challenge",
    "بيكوجنيتو_كوجنيتو_ريسيند_كونفيرماتيون_كود": "pycognito.Cognito.resend_confirmation_code",
    "بيكوجنيتو_كوجنيتو_رينيو_اكسيس_توكين": "pycognito.Cognito.renew_access_token",
    "بيكوجنيتو_كوجنيتو_سويتش_سيسيون": "pycognito.Cognito.switch_session",
    "بيكوجنيتو_كوجنيتو_سيند_فيريفيكاتيون": "pycognito.Cognito.send_verification",
    "بيكوجنيتو_كوجنيتو_ضبط_أساس_اتريبوتيس": "pycognito.Cognito.set_base_attributes",
    "بيكوجنيتو_كوجنيتو_ضبط_وسير_مفا_بريفيرينك": "pycognito.Cognito.set_user_mfa_preference",
    "بيكوجنيتو_كوجنيتو_فاليدات_فيريفيكاتيون": "pycognito.Cognito.validate_verification",
    "بيكوجنيتو_كوجنيتو_فيريفي_توكين": "pycognito.Cognito.verify_token",
    "بيكوجنيتو_كوجنيتو_فيريفي_توكينس": "pycognito.Cognito.verify_tokens",
    "بيكوجنيتو_كوجنيتو_فيريفي_سوفتوار_توكين": "pycognito.Cognito.verify_software_token",
    "بيكوجنيتو_كوجنيتو_كونفيرم_سيجن_وب": "pycognito.Cognito.confirm_sign_up",
    "بيكوجنيتو_كوجنيتو_كونفيرم_فورجوت_باسورد": "pycognito.Cognito.confirm_forgot_password",
    "بيكوجنيتو_كوجنيتو_لوجاوت": "pycognito.Cognito.logout",
    "بيكوجنيتو_كوجنيتو_ينيتيات_فورجوت_باسورد": "pycognito.Cognito.initiate_forgot_password",
    "بيكوجنيتو_وتيلس_توكين_نوع": "pycognito.utils.TokenType",
    "بيكوجنيتو_وتيلس_ريكويستس_سرب_اوث": "pycognito.utils.RequestsSrpAuth",
    "بيكوجنيتو_وسير_وبج": "pycognito.UserObj",
    "بيكوجنيتو_وسير_وبج_احذف": "pycognito.UserObj.delete",
    "بيكوجنيتو_وسير_وبج_ساف": "pycognito.UserObj.save",
    "بيكوجنيتو_يكسيبتيونس_MFA_تشالينج_استثناء": "pycognito.exceptions.MFAChallengeException",
    "بيكوجنيتو_يكسيبتيونس_MFA_تشالينج_استثناء_جلب_توكينس": "pycognito.exceptions.MFAChallengeException.get_tokens",
    "بيكوجنيتو_يكسيبتيونس_توكين_فيريفيكاتيون_استثناء": "pycognito.exceptions.TokenVerificationException",
    "بيكوجنيتو_يكسيبتيونس_سمسمفا_تشالينج_استثناء": "pycognito.exceptions.SMSMFAChallengeException",
    "بيكوجنيتو_يكسيبتيونس_سوفتوار_توكين_MFA_تشالينج_استثناء": "pycognito.exceptions.SoftwareTokenMFAChallengeException",
    "بيكوجنيتو_يكسيبتيونس_فورك_تشانج_باسورد_استثناء": "pycognito.exceptions.ForceChangePasswordException",
    "بيكوجنيتو_يكسيبتيونس_وارانت_استثناء": "pycognito.exceptions.WarrantException",
}

PYCOGNITO_CONSTS = {
    "بيكوجنيتو_اوس_سرب_G_HEX": "pycognito.aws_srp.G_HEX",
    "بيكوجنيتو_اوس_سرب_N_HEX": "pycognito.aws_srp.N_HEX",
    "بيكوجنيتو_اوس_سرب_اوسرب_NEW_باسورد_ريكويريد_تشالينج": "pycognito.aws_srp.AWSSRP.NEW_PASSWORD_REQUIRED_CHALLENGE",
    "بيكوجنيتو_اوس_سرب_اوسرب_SMS_MFA_تشالينج": "pycognito.aws_srp.AWSSRP.SMS_MFA_CHALLENGE",
    "بيكوجنيتو_اوس_سرب_اوسرب_باسورد_فيريفير_تشالينج": "pycognito.aws_srp.AWSSRP.PASSWORD_VERIFIER_CHALLENGE",
    "بيكوجنيتو_اوس_سرب_اوسرب_ديفيك_SRP_تشالينج": "pycognito.aws_srp.AWSSRP.DEVICE_SRP_CHALLENGE",
    "بيكوجنيتو_اوس_سرب_اوسرب_ديفيك_باسورد_فيريفير_تشالينج": "pycognito.aws_srp.AWSSRP.DEVICE_PASSWORD_VERIFIER_CHALLENGE",
    "بيكوجنيتو_اوس_سرب_اوسرب_سوفتوار_TOKEN_MFA_تشالينج": "pycognito.aws_srp.AWSSRP.SOFTWARE_TOKEN_MFA_CHALLENGE",
    "بيكوجنيتو_وتيلس_توكين_نوع_ID_TOKEN": "pycognito.utils.TokenType.ID_TOKEN",
    "بيكوجنيتو_وتيلس_توكين_نوع_اكسيس_TOKEN": "pycognito.utils.TokenType.ACCESS_TOKEN",
}

IMPORT_MODULES = ['pycognito', 'pycognito.aws_srp', 'pycognito.exceptions', 'pycognito.utils']
IMPORT_CHECK = r"(?<![\w.])(?:pycognito)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

PYCOGNITO_HELP = [
    "# pycognito - مكتبة pycognito للغة APL",
]

_PYCOGNITO_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _pycognito_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in PYCOGNITO_CONSTS:
        return PYCOGNITO_CONSTS[word]
    if word in PYCOGNITO_FUNCS:
        return PYCOGNITO_FUNCS[word] + (open_paren or "")
    return match.group(0)


def PYCOGNITO_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _PYCOGNITO_TOKEN.sub(_pycognito_replace, text)
