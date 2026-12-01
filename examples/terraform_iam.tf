resource "aws_iam_user" "tf_intern" {
  name = "tf-intern"
}

resource "aws_iam_policy" "tf_broad_passrole" {
  name = "tf-broad-passrole"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Sid": "PassRoleAndLambda",
        "Effect": "Allow",
        "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
        "Resource": "*"
      }
    ]
  }
  EOF
}

resource "aws_iam_user_policy_attachment" "tf_intern_attach" {
  user       = aws_iam_user.tf_intern.name
  policy_arn = aws_iam_policy.tf_broad_passrole.arn
}

resource "aws_iam_role" "tf_admin_exec" {
  name = "tf-admin-exec"
  assume_role_policy = jsonencode({
    Version = "2012-10-17",
    Statement = [
      {
        Effect = "Allow",
        Principal = {
          Service = "lambda.amazonaws.com"
        },
        Action = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "tf_admin_attach" {
  role       = aws_iam_role.tf_admin_exec.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
