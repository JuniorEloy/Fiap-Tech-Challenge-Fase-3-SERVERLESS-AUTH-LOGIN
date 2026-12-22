output "lambda_login_name" {
  value = aws_lambda_function.login.function_name
}

output "lambda_login_arn" {
  value = aws_lambda_function.login.arn
}

output "ssm_lambda_login_arn_param" {
  value = aws_ssm_parameter.lambda_login_arn.name
}
