"""Builds zt_stack.yaml from zt_block_lambda.py and probe.py. Run in this folder: python make_stack.py"""
import textwrap
code = textwrap.indent(open('zt_block_lambda.py').read(), ' ' * 10)
probe = textwrap.indent(open('probe.py').read(), ' ' * 10)
head = '''AWSTemplateFormatVersion: "2010-09-09"
Description: Task 5 lab - attacker and victim servers, NACL block Lambda, audit bucket. Stop the servers after use.
Parameters:
  Ami:
    Type: AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>
    Default: /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64
Resources:
  Vpc:
    Type: AWS::EC2::VPC
    Properties: {CidrBlock: 10.20.0.0/16, EnableDnsSupport: true, EnableDnsHostnames: true, Tags: [{Key: Name, Value: zt-lab}]}
  Igw:
    Type: AWS::EC2::InternetGateway
  IgwAttach:
    Type: AWS::EC2::VPCGatewayAttachment
    Properties: {VpcId: !Ref Vpc, InternetGatewayId: !Ref Igw}
  Routes:
    Type: AWS::EC2::RouteTable
    Properties: {VpcId: !Ref Vpc}
  DefaultRoute:
    Type: AWS::EC2::Route
    DependsOn: IgwAttach
    Properties: {RouteTableId: !Ref Routes, DestinationCidrBlock: 0.0.0.0/0, GatewayId: !Ref Igw}
  AttackerSubnet:
    Type: AWS::EC2::Subnet
    Properties: {VpcId: !Ref Vpc, CidrBlock: 10.20.1.0/24, MapPublicIpOnLaunch: true, AvailabilityZone: !Select [0, !GetAZs ""]}
  VictimSubnet:
    Type: AWS::EC2::Subnet
    Properties: {VpcId: !Ref Vpc, CidrBlock: 10.20.2.0/24, MapPublicIpOnLaunch: true, AvailabilityZone: !Select [0, !GetAZs ""]}
  AttackerRoutes:
    Type: AWS::EC2::SubnetRouteTableAssociation
    Properties: {SubnetId: !Ref AttackerSubnet, RouteTableId: !Ref Routes}
  VictimRoutes:
    Type: AWS::EC2::SubnetRouteTableAssociation
    Properties: {SubnetId: !Ref VictimSubnet, RouteTableId: !Ref Routes}
  VictimNacl:
    Type: AWS::EC2::NetworkAcl
    Properties: {VpcId: !Ref Vpc, Tags: [{Key: Name, Value: zt-victim-nacl}]}
  NaclAllowIn:
    Type: AWS::EC2::NetworkAclEntry
    Properties: {NetworkAclId: !Ref VictimNacl, RuleNumber: 100, Protocol: -1, RuleAction: allow, Egress: false, CidrBlock: 0.0.0.0/0}
  NaclAllowOut:
    Type: AWS::EC2::NetworkAclEntry
    Properties: {NetworkAclId: !Ref VictimNacl, RuleNumber: 100, Protocol: -1, RuleAction: allow, Egress: true, CidrBlock: 0.0.0.0/0}
  VictimNaclUse:
    Type: AWS::EC2::SubnetNetworkAclAssociation
    Properties: {SubnetId: !Ref VictimSubnet, NetworkAclId: !Ref VictimNacl}
  AttackerSg:
    Type: AWS::EC2::SecurityGroup
    Properties: {GroupDescription: attacker - nothing comes in, VpcId: !Ref Vpc}
  VictimSg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: victim - web from the attacker subnet only
      VpcId: !Ref Vpc
      SecurityGroupIngress: [{IpProtocol: tcp, FromPort: 80, ToPort: 80, CidrIp: 10.20.1.0/24}]
  ServerRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement: [{Effect: Allow, Principal: {Service: ec2.amazonaws.com}, Action: "sts:AssumeRole"}]
      ManagedPolicyArns: ["arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"]
  ServerProfile:
    Type: AWS::IAM::InstanceProfile
    Properties: {Roles: [!Ref ServerRole]}
  Victim:
    Type: AWS::EC2::Instance
    DependsOn: [DefaultRoute, VictimRoutes, NaclAllowIn, NaclAllowOut, VictimNaclUse]
    Properties:
      ImageId: !Ref Ami
      InstanceType: t3.micro
      SubnetId: !Ref VictimSubnet
      PrivateIpAddress: 10.20.2.50
      SecurityGroupIds: [!Ref VictimSg]
      IamInstanceProfile: !Ref ServerProfile
      Tags: [{Key: Name, Value: zt-victim}]
      UserData:
        Fn::Base64: |
          #!/bin/bash
          mkdir -p /srv/www && echo "zt victim" > /srv/www/index.html
          cat > /etc/systemd/system/ztweb.service <<'UNIT'
          [Unit]
          Description=lab web server
          [Service]
          ExecStart=/usr/bin/python3 -m http.server 80 --directory /srv/www
          Restart=always
          [Install]
          WantedBy=multi-user.target
          UNIT
          systemctl daemon-reload && systemctl enable --now ztweb
  Attacker:
    Type: AWS::EC2::Instance
    DependsOn: [DefaultRoute, AttackerRoutes]
    Properties:
      ImageId: !Ref Ami
      InstanceType: t3.micro
      SubnetId: !Ref AttackerSubnet
      PrivateIpAddress: 10.20.1.50
      SecurityGroupIds: [!Ref AttackerSg]
      IamInstanceProfile: !Ref ServerProfile
      Tags: [{Key: Name, Value: zt-attacker}]
      UserData:
        Fn::Base64: |
          #!/bin/bash
          mkdir -p /opt/zt && chmod 777 /opt/zt
          cat > /opt/zt/probe.py <<'PROBE'
'''
mid = '''          PROBE
  AuditBucket:
    Type: AWS::S3::Bucket
    DeletionPolicy: Retain
    UpdateReplacePolicy: Retain
    Properties:
      PublicAccessBlockConfiguration: {BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true}
  BlockRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement: [{Effect: Allow, Principal: {Service: lambda.amazonaws.com}, Action: "sts:AssumeRole"}]
      ManagedPolicyArns: ["arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"]
      Policies:
        - PolicyName: zt-block
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - {Effect: Allow, Action: "ec2:DescribeNetworkAcls", Resource: "*"}
              - Effect: Allow
                Action: ["ec2:CreateNetworkAclEntry", "ec2:DeleteNetworkAclEntry"]
                Resource: !Sub "arn:aws:ec2:${AWS::Region}:${AWS::AccountId}:network-acl/${VictimNacl}"
              - {Effect: Allow, Action: ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], Resource: !Sub "${AuditBucket.Arn}/state/*"}
              - {Effect: Allow, Action: "s3:PutObject", Resource: !Sub "${AuditBucket.Arn}/audit/*"}
              - Effect: Allow
                Action: "s3:ListBucket"
                Resource: !GetAtt AuditBucket.Arn
                Condition: {StringLike: {"s3:prefix": "state/*"}}
  BlockFunction:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: zt-block
      Runtime: python3.12
      Handler: index.handler
      Role: !GetAtt BlockRole.Arn
      Timeout: 30
      Environment:
        Variables:
          NACL_ID: !Ref VictimNacl
          BUCKET: !Ref AuditBucket
          ALLOWED_CIDR: 10.20.1.0/24
          PROTECTED: "10.20.1.0,10.20.1.1,10.20.1.2,10.20.1.3,10.20.1.255"
          TTL_S: "300"
          FAULT: "none"
          DELAY_S: "8"
      Code:
        ZipFile: |
'''
tail = '''  CleanupTimer:
    Type: AWS::Events::Rule
    Properties:
      ScheduleExpression: rate(1 minute)
      Targets: [{Id: cleanup, Arn: !GetAtt BlockFunction.Arn, Input: '{"action": "cleanup"}'}]
  CleanupPermission:
    Type: AWS::Lambda::Permission
    Properties: {FunctionName: !Ref BlockFunction, Action: "lambda:InvokeFunction", Principal: events.amazonaws.com, SourceArn: !GetAtt CleanupTimer.Arn}
  BridgeUser:
    Type: AWS::IAM::User
    Properties:
      UserName: zt-bridge
      Policies:
        - PolicyName: invoke-zt-block-only
          PolicyDocument:
            Version: "2012-10-17"
            Statement: [{Effect: Allow, Action: "lambda:InvokeFunction", Resource: !GetAtt BlockFunction.Arn}]
Outputs:
  Bucket: {Value: !Ref AuditBucket}
  Function: {Value: !Ref BlockFunction}
  BridgeMap: {Value: "10.0.0.3=10.20.1.50"}
  VictimIp: {Value: 10.20.2.50}
'''
open('zt_stack.yaml', 'w').write(head + probe + mid + code + tail)
