$ErrorActionPreference='Stop'
function Get-McgsBlobHash([byte[]]$Value) {
 $hash=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($hash.ComputeHash($Value))).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
}
function Open-McgsReadConnection([string]$Path,[bool]$ReadOnly) {
 $mcgsConnection=New-Object System.Data.Odbc.OdbcConnection
 $mcgsConnection.ConnectionString='Driver={Microsoft Access Driver (*.mdb, *.accdb)};Dbq='+$Path+';ReadOnly='+[int]$ReadOnly+';'
 $mcgsConnection.Open();return $mcgsConnection
}
function Get-McgsSnapshot($Connection) {
 $snapshot=[ordered]@{}
 foreach($table in @($Connection.GetSchema('Tables') | Where-Object TABLE_TYPE -eq 'TABLE' | Sort-Object TABLE_NAME)) {
  $name=$table.TABLE_NAME;$cmd=$Connection.CreateCommand();$cmd.CommandText='SELECT * FROM ['+$name.Replace(']',']]')+'] ORDER BY 1';$reader=$cmd.ExecuteReader();$rows=@();$columns=@()
  try {
   for($i=0;$i -lt $reader.FieldCount;$i++){$columns+=@($reader.GetName($i))}
   while($reader.Read()) {
    $row=[ordered]@{}
    for($i=0;$i -lt $reader.FieldCount;$i++){
     $value=$reader.GetValue($i)
     if($value -is [byte[]]){$cell=[ordered]@{bytes=$value.Length;sha256=(Get-McgsBlobHash $value)}}elseif($value -is [DBNull]){$cell=$null}else{$cell=[string]$value}
     $row[$reader.GetName($i)]=$cell
    }
    $rows+=@([PSCustomObject]$row)
   }
  }finally{$reader.Close();$cmd.Dispose()}
  $snapshot[$name]=[PSCustomObject]@{columns=$columns;rows=$rows}
 }
 return $snapshot
}
function Get-McgsCanonical($Value){return ConvertTo-Json -InputObject $Value -Depth 15 -Compress}
function Read-TableSnapshot([string]$Path) {
    $c=Open-McgsReadConnection $Path $true
    try { return Get-McgsSnapshot $c } finally { $c.Close() }
}
$dir=(Get-Location).Path
$target=Join-Path $dir 'candidate.MCP'
$reference=Join-Path $dir 'reference.MCP'
$expected=Read-TableSnapshot $reference
$c=Open-McgsReadConnection $target $false
try {
    foreach($row in @(
        @{Sql="UPDATE [System] SET [lbContext]=? WHERE [strName]='MCGSLINGUIST'";File='language.bin'},
        @{Sql="UPDATE [WndControl] SET [lbObjects]=? WHERE [iID]=1";File='control.bin'}
    )){
        $bytes=[IO.File]::ReadAllBytes((Join-Path $dir $row.File))
        $cmd=$c.CreateCommand()
        try {
            $cmd.CommandText=$row.Sql
            $cmd.Parameters.Add('blob',[System.Data.Odbc.OdbcType]::Image,$bytes.Length).Value=$bytes
            if($cmd.ExecuteNonQuery() -ne 1){throw 'Unexpected update count'}
        } finally { $cmd.Dispose() }
    }
} finally { $c.Close() }
$actual=Read-TableSnapshot $target
if($actual.Count -ne $expected.Count){throw 'Table count mismatch'}
foreach($k in $expected.Keys){
    if((Get-McgsCanonical $actual[$k]) -cne (Get-McgsCanonical $expected[$k])){throw "Mismatch in $k"}
}
[ordered]@{tables=$actual.Count;window_rows=$actual.WndUser.rows.Count;triggers=$actual.Trigger.rows.Count} | ConvertTo-Json -Compress
