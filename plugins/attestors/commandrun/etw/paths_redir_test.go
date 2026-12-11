// jade:ring local

package etw

import "testing"

// A mapped drive can be among the volumes, its device being the redirector's: the name of one of its
// files is then a share's file, and must come out as UNC (which IsNetworkPath refuses to read), not as
// a drive-letter path that reads as local (review round 5 of the core).
func TestMapNTPathNamesAMappedDrivesFileByItsShareWhenTheDriveIsAmongTheVolumes(t *testing.T) {
	vols := []NTVolume{
		{Device: `\Device\HarddiskVolume3`, Drive: `C:`},
		{Device: `\Device\LanmanRedirector\;Z:0000000000012345\srv\share`, Drive: `Z:`},
	}
	got, ok := MapNTPath(vols, `\Device\LanmanRedirector\;Z:0000000000012345\srv\share\dir\f.txt`)
	if !ok || got != `\\srv\share\dir\f.txt` || !IsNetworkPath(got) {
		t.Errorf("a file on a mapped drive: %q ok=%v network=%v, want the UNC form, refused as a network path", got, ok, IsNetworkPath(got))
	}
	if got, ok := MapNTPath(vols, `\Device\HarddiskVolume3\x\y.txt`); !ok || got != `C:\x\y.txt` {
		t.Errorf("a local volume's file still maps to its drive letter: %q ok=%v", got, ok)
	}
}
