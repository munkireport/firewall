var format_firewall_global_state = function(colNumber, row){
    var col = $('td:eq('+colNumber+')', row),
        colvar = col.text();
    if (colvar == "0"){
        colvar = '<span class="label label-danger">'+i18n.t('firewall.allow_all')+'</span>'
    } else if (colvar == "1"){
        colvar = '<span class="label label-warning">'+i18n.t('firewall.limit')+'</span>'
    } else if (colvar == "2"){
        colvar = '<span class="label label-success">'+i18n.t('firewall.block_all')+'</span>'
    } else {
        colvar = colvar
    }
    col.html(colvar)
}

/**
 * Firewall global state filter
 */
var firewall_global_state_filter = function(colNumber, d) {
    if (d.search.value.match(/^fw_global_off$/)) {
        d.columns[colNumber].search.value = '= 0';
        d.search.value = '';
    }
    
    if (d.search.value.match(/^fw_global_limited$/)) {
        d.columns[colNumber].search.value = '= 1';
        d.search.value = '';
    }
    
    if (d.search.value.match(/^fw_global_block_all$/)) {
        d.columns[colNumber].search.value = '= 2';
        d.search.value = '';
    }
}

/**
 * Firewall stealth enabled filter
 */
var firewall_stealth_filter = function(colNumber, d) {
    if (d.search.value.match(/^fw_stealth_on$/)) {
        d.columns[colNumber].search.value = '= 1';
        d.search.value = '';
    }
    
    if (d.search.value.match(/^fw_stealth_off$/)) {
        d.columns[colNumber].search.value = '= 0';
        d.search.value = '';
    }
}

/**
 * Firewall allow signed filter
 */
var firewall_allowsigned_filter = function(colNumber, d) {
    if (d.search.value.match(/^fw_allowsigned_yes$/)) {
        d.columns[colNumber].search.value = '= 1';
        d.search.value = '';
    }
    
    if (d.search.value.match(/^fw_allowsigned_no$/)) {
        d.columns[colNumber].search.value = '= 0';
        d.search.value = '';
    }
}

/**
 * Firewall allow download signed filter
 */
var firewall_allowdownloadsigned_filter = function(colNumber, d) {
    if (d.search.value.match(/^fw_allowdownload_yes$/)) {
        d.columns[colNumber].search.value = '= 1';
        d.search.value = '';
    }
    
    if (d.search.value.match(/^fw_allowdownload_no$/)) {
        d.columns[colNumber].search.value = '= 0';
        d.search.value = '';
    }
}
