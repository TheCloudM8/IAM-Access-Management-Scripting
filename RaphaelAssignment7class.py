'''
Gregory Raphael Jr.
CYBR 103
Assignment 7 - Modeling Cybersecurity Objects with Classes
Date Completed - 12/06/2026
AWS Access Management Program:
  AccessPolicy - supporting class: named list of allowed actions
  IAMUser - parent class: standard IAM user with default attached policy
  AdminUse - child class: Privileged IAM user with elevated permissions
'''

class AccessPolicy:
    '''Supporting class: list of actions a user is allowed to perform.'''
    def __init__(self, policy_name, description, allowed_actions):
        '''Setup policy name, description, actions, and default configs.'''
        self.policy_name = policy_name
        self.description = description
        self.allowed_actions = allowed_actions
        self.policy_type = 'Customer managed'

    def allows(self, action):
        '''Return True if this policy allows the action.'''
        return action in self.allowed_actions

    def add_action(self, action):
        '''Add an action if valid and not present.'''
        if ':' not in action or ' ' in action:
            print(f"Invalid action '{action}'. Use the following schema - service:Action.")
            return False
        elif action in self.allowed_actions:
            print(f"'{action}' is already in {self.policy_name}")
            return False
        else:
            self.allowed_actions.append(action)
            return True

    def remove_action(self, action):
        '''Remove an action from the policy if present.'''
        if action in self.allowed_actions:
            self.allowed_actions.remove(action)

    def __str__(self):
        '''Return policy in desired format.'''
        return f"{self.policy_name}: {(self.description)} - ({', '.join(self.allowed_actions)})"

# p = AccessPolicy("Test Policy", 'Default Permissions', ['s3:GetObject', 'ec2:StartInstances'])
# print(p)



class IAMUser:
    '''Parent class: standard AWS IAM user.'''
    def __init__(self, username, account_id, policy):
        '''Setup user with default policy. MFA disabled + account is_Active.'''
        self.username = username
        self.account_id = account_id
        self.policy = policy
        self.mfa_enabled = False
        self.is_active = True

    def enable_mfa(self):
        '''Enable MFA for desired user.'''
        self.mfa_enabled = True

    def disable_account(self):
        '''Deactivate desired user account.'''
        self.is_active = False

    def can_perform(self, action):
        '''Return True if user is_active + action present in attached policy.'''
        return self.is_active and self.policy.allows(action)

    def display_info(self):
        '''Print user details and attached policy.'''
        print(f'User: {self.username} (account {self.account_id})')
        print(f'  Active: {self.is_active} | MFA: {self.mfa_enabled}')
        print(f'  Policy: {self.policy}')


# user = IAMUser('graphael', '123456789012', p)
# user.display_info()
# print(user.can_perform('s3:GetObject'))
# user.disable_account()
# print(user.can_perform('ec2:StartInstances'))



class AdminUser(IAMUser):
    '''Child class: privileged access AWS IAM user / break glass.'''
    def __init__(self, username, account_id, policy, admin_level):
        '''Setup an admin with IAMUser's permissions + elevated admin privileges.'''
        super().__init__(username, account_id, policy)
        self.admin_level = admin_level
        self.audit_log = []

    def can_perform(self, action):
        '''Override: admins must have MFA enabled.'''
        if not self.mfa_enabled:
            return False
        return super().can_perform(action)

    def grant_action(self, user, action):
        '''Grant an action to users and log if successful.'''
        if user.policy.add_action(action):
            self.audit_log.append(f'Granted {action} to {user.username}')
        else:
            self.audit_log.append(f'Failed to grant {action} to {user.username}')

    def revoke_action(self, user, action):
        '''Remove an action from desired users policy and log API call.'''
        user.policy.remove_action(action)
        self.audit_log.append(f'Revoked {action} from {user.username}')

    def disable_user(self, user):
        '''Deactivate desired user account and log API call.'''
        user.disable_account()
        self.audit_log.append(f'Disabled {user.username}')

    def display_info(self):
        '''Override: show parent info + admin level + audit log count.'''
        super().display_info()
        print(f'  Admin level: {self.admin_level}')
        print(f'  Audit log entries: {len(self.audit_log)}')

# admin_policy = AccessPolicy('SecurityAdmin', 'elevated IAM and logging privileges', ['iam:CreateUser', 'iam:DeleteUser'])
# admin = AdminUser('admin_greg', '12345678912', admin_policy, 'Security')
# print(admin.can_perform('iam:CreateUser'))
# admin.enable_mfa()
# print(admin.can_perform('iam:CreateUser'))
# admin.grant_action(user, 'guardduty:GetFindings')
# admin.grant_action(user, 'bad action')
# admin.display_info()
#
# for entry in admin.audit_log:
#     print(entry)








