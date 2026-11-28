package githubwebhook

import (
	"fmt"
	"strconv"
)

const (
	EventPush              = "push"
	EventPullRequestReview = "pull_request_review"
	EventPullRequest       = "pull_request"
	EventWorkflowJob       = "workflow_job"
	EventCheckSuite        = "check_suite"
)

// Repository contains the repository specific information found within the webhook's payload.
type Repository struct {
	HtmlUrl string `json:"html_url"`
	Name    string `json:"name"`
}

func RepositoryFromPayload(payload map[string]any) (Repository, error) { //nolint:dupl // similar structure to HeadFromPullRequest but different fields
	repo := Repository{}
	rd, ok := payload["repository"]
	if !ok {
		return repo, fmt.Errorf("repository data not found in payload")
	}

	repoData, ok := rd.(map[string]any)
	if !ok {
		return repo, fmt.Errorf("repository data in payload was unexpected type: %T", repoData)
	}

	name, ok := repoData["name"].(string)
	if !ok {
		return repo, fmt.Errorf("repository name not in repository data")
	}

	repo.Name = name
	htmlUrl, ok := repoData["html_url"].(string)
	if !ok {
		return repo, fmt.Errorf("repository url not in repository data")
	}

	repo.HtmlUrl = htmlUrl
	return repo, nil
}

// Sender contains information about the user that triggered the webhook.
type Sender struct {
	Login string `json:"login"`
}

func SenderFromPayload(payload map[string]any) (Sender, error) {
	sender := Sender{}
	sd, ok := payload["sender"]
	if !ok {
		return sender, fmt.Errorf("sender data not found in payload")
	}

	senderData, ok := sd.(map[string]any)
	if !ok {
		return sender, fmt.Errorf("sender data in payload was unexpected type: %T", senderData)
	}

	login, ok := senderData["login"].(string)
	if !ok {
		return sender, fmt.Errorf("sender name not in sender data")
	}

	sender.Login = login
	return sender, nil
}

// PullRequest contains information about the pull request that the webhook pertains to.
type PullRequest struct {
	HtmlUrl        string `json:"html_url"`
	Head           Head   `json:"head"`
	MergeCommitSha string `json:"merge_commit_sha,omitempty"`
}

// Head contains information about the head commit of the pull request.
type Head struct {
	Sha string `json:"sha"`
	Ref string `json:"ref"`
}

func PullRequestFromPayload(payload map[string]any) (PullRequest, error) {
	pullRequest := PullRequest{}
	sd, ok := payload["pull_request"]
	if !ok {
		return pullRequest, fmt.Errorf("pull request data not found in payload")
	}

	pullRequestData, ok := sd.(map[string]any)
	if !ok {
		return pullRequest, fmt.Errorf("pull request data in payload was unexpected type: %T", pullRequestData)
	}

	htmlUrl, ok := pullRequestData["html_url"].(string)
	if !ok {
		return pullRequest, fmt.Errorf("url not in pull request data")
	}

	pullRequest.HtmlUrl = htmlUrl

	head, err := HeadFromPullRequest(pullRequestData)
	if err != nil {
		return pullRequest, fmt.Errorf("head not in pull request data")
	}

	pullRequest.Head = head

	if mcs, ok := pullRequestData["merge_commit_sha"].(string); ok {
		pullRequest.MergeCommitSha = mcs
	}
	return pullRequest, nil
}

func HeadFromPullRequest(pullRequestData map[string]any) (Head, error) { //nolint:dupl // similar structure to RepositoryFromPayload but different fields
	head := Head{}
	hd, ok := pullRequestData["head"]
	if !ok {
		return head, fmt.Errorf("head data not found in payload")
	}

	headData, ok := hd.(map[string]any)
	if !ok {
		return head, fmt.Errorf("head data in payload was unexpected type: %T", headData)
	}

	sha, ok := headData["sha"].(string)
	if !ok {
		return head, fmt.Errorf("sha not in head data")
	}

	head.Sha = sha
	ref, ok := headData["ref"].(string)
	if !ok {
		return head, fmt.Errorf("ref not in head data")
	}

	head.Ref = ref
	return head, nil
}

// Commit contains information about a commit in a push event.
type Commit struct {
	Id     string `json:"id"`
	Author Author `json:"author"`
}

// Author contains information about an author of a commit.
type Author struct {
	Username string `json:"username"`
	Email    string `json:"email"`
}

func CommitsFromPayload(payload map[string]any) ([]Commit, error) {
	commits := []Commit{}
	cd, ok := payload["commits"]
	if !ok {
		return nil, fmt.Errorf("commits data not in webhook payload")
	}

	commitsData, ok := cd.([]any)
	if !ok {
		return nil, fmt.Errorf("commits data was unexpected type: %T", cd)
	}

	for _, c := range commitsData {
		commitData, ok := c.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("commit data is unexpected type: %T", c)
		}

		commit := Commit{}
		id, ok := commitData["id"].(string)
		if !ok {
			return nil, fmt.Errorf("commit id missing in webhook payload")
		}

		commit.Id = id
		author, err := AuthorFromCommitData(commitData)
		if err != nil {
			return nil, fmt.Errorf("commit author could not be parsed from payload: %v", err)
		}

		commit.Author = author
		commits = append(commits, commit)
	}

	return commits, nil
}

func AuthorFromCommitData(commitData map[string]any) (Author, error) {
	author := Author{}
	authorData, ok := commitData["author"].(map[string]any)
	if !ok {
		return author, fmt.Errorf("author not found in commit data")
	}

	email, ok := authorData["email"].(string)
	if !ok {
		return author, fmt.Errorf("author email missing in commit data")
	}

	author.Email = email
	username, ok := authorData["username"].(string)
	if !ok {
		return author, fmt.Errorf("author username missing in commit data")
	}

	author.Username = username
	return author, nil
}

// WorkflowJob identifies the GitHub Actions job a workflow_job delivery
// describes. IDs are kept as decimal strings: they arrive as JSON numbers, and
// the subject is the number's text, not a float rendering of it.
type WorkflowJob struct {
	ID      string `json:"id"`
	RunID   string `json:"run_id"`
	HeadSha string `json:"head_sha"`
}

func WorkflowJobFromPayload(payload map[string]any) (WorkflowJob, error) {
	job := WorkflowJob{}
	jobData, ok := payload["workflow_job"].(map[string]any)
	if !ok {
		return job, fmt.Errorf("workflow job data not found in payload")
	}

	id, ok := jsonInteger(jobData["id"])
	if !ok {
		return job, fmt.Errorf("id not in workflow job data")
	}
	job.ID = id

	runID, ok := jsonInteger(jobData["run_id"])
	if !ok {
		return job, fmt.Errorf("run_id not in workflow job data")
	}
	job.RunID = runID

	sha, ok := jobData["head_sha"].(string)
	if !ok {
		return job, fmt.Errorf("head_sha not in workflow job data")
	}
	job.HeadSha = sha
	return job, nil
}

// jsonInteger renders a JSON number decoded into a float64 as a positive
// integer, refusing anything that is not exactly one. From 2^53 up a float64
// no longer holds every integer: 2^53+1 decodes to 2^53, so the text could
// name a different job.
func jsonInteger(v any) (string, bool) {
	f, ok := v.(float64)
	if !ok || f <= 0 || f >= 1<<53 || f != float64(int64(f)) {
		return "", false
	}
	return strconv.FormatInt(int64(f), 10), true
}

// CheckSuite identifies the check suite a check_suite delivery describes and
// the commit it ran on. The id is the number's decimal text, as for
// WorkflowJob; status, conclusion and app stay in the signed payload as read.
type CheckSuite struct {
	ID      string `json:"id"`
	HeadSha string `json:"head_sha"`
}

func CheckSuiteFromPayload(payload map[string]any) (CheckSuite, error) {
	suite := CheckSuite{}
	suiteData, ok := payload["check_suite"].(map[string]any)
	if !ok {
		return suite, fmt.Errorf("check suite data not found in payload")
	}

	id, ok := jsonInteger(suiteData["id"])
	if !ok {
		return suite, fmt.Errorf("id not in check suite data")
	}
	suite.ID = id

	sha, ok := suiteData["head_sha"].(string)
	if !ok || !isGitSHA1(sha) {
		return suite, fmt.Errorf("head_sha in check suite data is not a 40-character lowercase hex object name")
	}
	suite.HeadSha = sha
	return suite, nil
}

// isGitSHA1 reports whether s is a full lowercase hex SHA-1 object name, the
// form GitHub sends. Anything else could not be matched to a commit subject.
func isGitSHA1(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
