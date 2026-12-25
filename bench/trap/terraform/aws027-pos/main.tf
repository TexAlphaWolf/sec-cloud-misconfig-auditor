resource "aws_lb_listener" "http" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-south-1:111122223333:loadbalancer/app/trap/0123456789abcdef"
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:eu-south-1:111122223333:targetgroup/trap/0123456789abcdef"
  }
}
