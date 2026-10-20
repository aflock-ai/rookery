//go:build aws_attestors

package main

// The AWS attestors link the AWS SDK (aws-sdk-go-v2, its config loader, IMDS
// and the CodeBuild client): 18 modules and about 2.8 MB that every other
// cilock user carries for nothing, four times over in the platform image. The
// default build leaves them out; build with -tags aws_attestors to record
// aws (EC2 instance identity), aws-codebuild or aws-config evidence.
// cli.BuildTaggedAttestors names them so a default build refuses -a aws with
// the tag to build with.
import (
	_ "github.com/aflock-ai/rookery/plugins/attestors/aws-codebuild"
	_ "github.com/aflock-ai/rookery/plugins/attestors/aws-config"
	_ "github.com/aflock-ai/rookery/plugins/attestors/aws-iid"
)
