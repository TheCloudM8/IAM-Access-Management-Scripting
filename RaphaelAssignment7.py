'''
Gregory Raphael Jr.
CYBR 103
Assignment 7 - Modeling Cybersecurity Objects with Classes
Date Completed - 12/06/2026
'''

import RaphaelAssignment7class as iam

print('=' * 50)
print('Class: AccessPolicy')
print('=' * 50)

policy1 = iam.AccessPolicy('ReadOnlyLogs', 'Log access for SOC analysts',
                           ['cloudtrail:LookupEvents'])

print('\n--- Policy 1 ---')
print(policy1)
print('Default policy type:', policy1.policy_type)
policy1.add_action('s3:GetObject')  # Valid entry
policy1.add_action('bad action')  # Invalid entry, rejected
print(policy1)


policy2 = iam.AccessPolicy('NetworkAdmin',
                           'Manage VPC security groups (sg) and '
                           'network access control lists (NACLs)',
                           ['ec2:DescribeSecurityGroups'])

print('\n--- Policy 2 ---')
print(policy2)
policy2.add_action('ec2:AuthorizeSecurityGroupIngress')  # Valid entry
policy2.add_action('ec2:DescribeSecurityGroups')  # Duplicate entry, rejected
print(policy2)


policy3 = iam.AccessPolicy('IncidentResponse', 'Isolate compromised instances',
                           ['ec2:StopInstances', 'ec2:CreateSnapshot'])

print('\n--- Policy 3 ---')
print(policy3)

policy3.remove_action('ec2:CreateSnapshot')  # Valid removal
policy3.add_action('guardduty:GetFindings')  # Valid entry
print(policy3)



print('\n')
print('=' * 50)
print('Class: IAMUser')
print('=' * 50)

user1_policy = iam.AccessPolicy('DevAccess', 'Developer EC2 access',
                                ['ec2:StartInstances'])
user1 = iam.IAMUser('graphael1', '111111111111', user1_policy)
print('\n--- User 1 ---')
user1.display_info()  #  default: MFA disabled + is_active
user1.enable_mfa()
user1.policy.add_action('ec2:StopInstances') #  Composition: calling AccessPolicy method through user
print('Can stop instances:', user1.can_perform('ec2:StopInstances'))
user1.display_info()


user2_policy = iam.AccessPolicy('BillingReadOnly', 'View billing data',
                                ['ce:GetCostAndUsage'])
user2 = iam.IAMUser('graphael2', '222222222222', user2_policy)

print('\n--- User 2 ---')
user2.display_info()
print('Can view costs:', user2.can_perform('ce:GetCostAndUsage'))
print('Can delete users:', user2.can_perform('iam:DeleteUser'))
user2.disable_account()
print('After disable:', user2.can_perform('ce:GetCostAndUsage'))
user2.display_info()


user3_policy = iam.AccessPolicy('DataAnalyst', 'Read Only access to S3 data',
                                ['s3:GetObject', 's3:ListBucket'])
user3 = iam.IAMUser('graphael3', '333333333333', user3_policy)

print('\n--- User 3 ---')
user3.display_info()
user3.policy.remove_action('s3:ListBucket')  # Composition: calling AccessPolicy method through user
user3.policy.add_action('bad action')  # invalid, rejected
print('Can list buckets:', user3.can_perform('s3:ListBucket'))
user3.display_info()

print('\n--- Independence check ---')
print('User 1 policy:', user1.policy)
print('User 2 policy:', user2.policy)
print('User 2 MFA enabled:', user2.mfa_enabled)

print('\n' + '=' * 50)
print('Class: AdminUser')
print('=' * 50)

admin1_policy = iam.AccessPolicy('SecurityAdmin', 'IAM and logging control',
                                 ['iam:CreateUser', 'iam:DeleteUser'])
admin1 = iam.AdminUser('admin_greg', '444444444444', admin1_policy,
                       'Security')

print('\n--- Admin 1 ---')
admin1.display_info()  # Overridden: adds admin details
print('Can delete users (MFA off):', admin1.can_perform('iam:DeleteUser'))
admin1.enable_mfa()  # Inherited from IAMUser
print('Can delete users (MFA on):', admin1.can_perform('iam:DeleteUser'))
admin1.grant_action(user3, 's3:PutObject')
admin1.grant_action(user3, 'bad action')
admin1.display_info()
for entry in admin1.audit_log:
    print('  Log:', entry)

admin2_policy = iam.AccessPolicy('IAMAuditor', 'Review IAM users and roles',
                                 ['iam:ListUsers', 'iam:GetUser'])
admin2 = iam.AdminUser('admin_third_party', '555555555555',
                       admin2_policy, 'Audit')

print('\n--- Admin 2 ---')
admin2.enable_mfa()  # Inherited
admin2.revoke_action(user1, 'ec2:StopInstances')
admin2.disable_user(user3)
admin2.display_info()
for entry in admin2.audit_log:
    print('  Log:', entry)
print('User 1 after revoke:', user1.policy)
print('User 3 active:', user3.is_active)

admin3_policy = iam.AccessPolicy('BreakGlass', 'Emergency access only',
                                 ['cloudtrail:StopLogging'])
admin3 = iam.AdminUser('admin_breakglass', '666666666666', admin3_policy,
                       'Full')

print('\n--- Admin 3 ---')
print('Can stop logging (MFA off):',
      admin3.can_perform('cloudtrail:StopLogging'))  # Blocked by override
admin3.disable_account()  # Inherited from IAMUser
admin3.display_info()