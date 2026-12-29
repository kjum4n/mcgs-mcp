param([Parameter(Mandatory=$true)][string]$DatabasePath,[string]$Table='',[int]$Limit=50,[switch]$DeviceArchive,[switch]$WindowArchives)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$engine=$null;$db=$null;$rs=$null
try {
 $engine=New-Object -ComObject DAO.DBEngine.36
 $db=$engine.OpenDatabase($DatabasePath,$false,$true)
 $tables=@()
 foreach($t in $db.TableDefs) { try { if($t.Name -notmatch '^(MSys|~)'){$tables+=,[string]$t.Name} } finally {[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($t)} }
 if($Table -eq '') { @{tables=@($tables|Sort-Object);dao_version=$engine.Version} | ConvertTo-Json -Depth 12 -Compress; exit 0 }
 if($Table -cnotin $tables){throw 'Unknown table name'}
 $escaped=$Table.Replace(']',']]')
 $rs=$db.OpenRecordset("SELECT * FROM [$escaped]",4)
 if($WindowArchives){
  if($Table -cne 'WndUser'){throw 'Wrong table'}
  $rows=@();$total=0
  while(-not $rs.EOF){
   $value=$rs.Fields.Item('lbObjects').Value
   $total+=$value.Length
   if($value -isnot [byte[]] -or $total -gt 16777216 -or $rows.Count -ge 200){throw 'Archive limit'}
   $rows+=@{id=$rs.Fields.Item('iID').Value;name=$rs.Fields.Item('strName').Value;archive=[Convert]::ToBase64String($value)}
   $rs.MoveNext()
  }
  @{rows=$rows}|ConvertTo-Json -Depth 5 -Compress
  exit 0
 }
 if($DeviceArchive){
  if($Table -cne 'WndDevice' -or $rs.EOF){throw 'Missing device document'}
  $blob=$rs.Fields.Item('lbObjects').Value
  if($blob -isnot [byte[]] -or $blob.Length -gt 4194304){throw 'Unsupported device document'}
  $rs.MoveNext()
  if(-not $rs.EOF){throw 'Multiple device documents'}
  @{archive=[Convert]::ToBase64String($blob)} | ConvertTo-Json -Compress
  exit 0
 }
 $fields=@();for($i=0;$i -lt $rs.Fields.Count;$i++){ $f=$rs.Fields.Item($i);try{$fields+=,@{name=$f.Name;dao_type=$f.Type}}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($f)} }
 $rows=@();$sha=[Security.Cryptography.SHA256]::Create()
 try {
  while(-not $rs.EOF -and $rows.Count -lt $Limit){
   $row=[ordered]@{};for($i=0;$i -lt $rs.Fields.Count;$i++){$f=$rs.Fields.Item($i);try{if($f.Name -match "password|passwd|pwd"){$v="[redacted]"}else{$v=$f.Value};if($null -eq $v -or $v -is [DBNull]){$v=$null}elseif($v -is [byte[]]){$v=@{kind='binary';size=$v.Length;sha256=([BitConverter]::ToString($sha.ComputeHash($v))).Replace('-','').ToLowerInvariant()}}elseif($v -is [datetime]){$v=$v.ToString('o')}elseif($v -is [string] -and $v.Length -gt 4096){$v=$v.Substring(0,4096)+' [truncated]'};$row[$f.Name]=$v}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($f)}}
   $rows+=,$row;$rs.MoveNext()
  }
 } finally {$sha.Dispose()}
 @{table=$Table;fields=$fields;rows=$rows;truncated=(-not $rs.EOF)} | ConvertTo-Json -Depth 20 -Compress
} finally {
 if($null -ne $rs){try{$rs.Close()}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($rs)}}
 if($null -ne $db){try{$db.Close()}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db)}}
 if($null -ne $engine){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($engine)}
}
